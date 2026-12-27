#![cfg(test)]
//! The decision on a click: the checks of C2 9.3 in their order, the limits of 9.4 and the lock of 9.6.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::example;
use sw_docs::v2::approval::{Approval, Ask, Change};
use sw_docs::v2::appstate::{AppState, Open};
use sw_docs::v2::click::{Click, Target, VERBS};
use sw_docs::v2::nodestate::NodeState;
use sw_docs::v2::policy::{Environment, Policy, Rights, Set};
use sw_docs::v2::{Action, CopyReason, DataCopy, Running, Step, Used};
use sw_policy::Code;
use sw_policy::v2::click::{
    self, Accepted, Decision, InForce, Look, Minute, SERVER_DAY, Server, by_itself, by_root,
    decide, ended,
};
use sw_sig::sha256;
use sw_text::Source;

const NOW: u64 = 1_800_000_000;

const FITS: InForce = InForce {
    fits: true,
    updates_by_touch: false,
    updates_by_itself: false,
    server_access: false,
};

/// A server on which everything works, with the app `shop` of today and the app `old` of 0.1.0.
#[derive(Clone)]
struct World {
    policy: Option<Policy>,
    state: NodeState,
    apps: BTreeMap<String, AppState>,
    damaged: BTreeSet<String>,
    running: BTreeSet<String>,
    look: Look,
    minute: Minute,
    now: u64,
    next: u32,
}

fn app(name: &str, form: u32) -> AppState {
    AppState {
        app: name.to_owned(),
        environment: "production".to_owned(),
        generation: 1,
        user: "swa-0123456789abcdef".to_owned(),
        form,
        approval: (form == 2).then_some([4; 32]),
        removed: None,
        data_kept: false,
        stopped: false,
        self_off: false,
        undo_until: (form == 2).then_some(NOW + 10 * 86_400),
        docker_until: None,
        open: None,
        ports: Vec::new(),
        runs: vec![Running {
            container: name.to_owned(),
            source: Source {
                registry: "registry.example.com".to_owned(),
                path: "team/app".to_owned(),
            },
            tag: None,
            digest: [5; 32],
            seen: NOW,
        }],
        before: Vec::new(),
        not_again: Vec::new(),
        copies: Vec::new(),
        clicked: Vec::new(),
        used: Vec::new(),
    }
}

impl World {
    fn new() -> World {
        let policy = Policy::parse(example("policy-2").as_bytes()).unwrap();
        World {
            policy: Some(policy),
            state: NodeState {
                node: "app-1".to_owned(),
                epoch: 1,
                seq: 1,
                bundle: None,
                quarantine_until: None,
                created: 1,
                locked: None,
                clicks: None,
                used: Vec::new(),
            },
            apps: [app("old", 1), app("shop", 2)]
                .map(|a| (a.app.clone(), a))
                .into(),
            damaged: BTreeSet::new(),
            running: BTreeSet::new(),
            look: Look {
                up: Some(true),
                ready: true,
                no_filter: false,
                in_force: Some(FITS),
            },
            minute: Minute::default(),
            now: NOW,
            next: 0,
        }
    }

    /// A fresh click, made now.
    fn click(&mut self, verb: Action, app: &str) -> Click {
        self.next += 1;
        Click {
            id: format!("7k2f9qxm4a8b6c3d5e1g0h{:04}", self.next),
            node: "app-1".to_owned(),
            created: self.now,
            verb,
            target: match verb {
                Action::Lock => Target::Server,
                _ => Target::App(app.to_owned()),
            },
            by: "admin-lead".to_owned(),
        }
    }

    /// What root's own command on the server says of `shop`.
    fn root(&self, verb: Action) -> Result<(), Code> {
        let look = self.look;
        let server = Server {
            name: "app-1",
            policy: self.policy.as_ref(),
            state: &self.state,
            apps: &self.apps,
            damaged: &self.damaged,
            running: &self.running,
            newest: 41,
            look: &move |_: &str| look,
        };
        by_root(&server, "shop", verb)
    }

    /// What the night says of `name`.
    fn night(&self, name: &str) -> Result<(), Code> {
        let look = self.look;
        let server = Server {
            name: "app-1",
            policy: self.policy.as_ref(),
            state: &self.state,
            apps: &self.apps,
            damaged: &self.damaged,
            running: &self.running,
            newest: 41,
            look: &move |_: &str| look,
        };
        by_itself(&server, name)
    }

    fn decide(&mut self, bytes: &[u8]) -> Result<Accepted, Code> {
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
        match decide(&server, bytes, &mut self.minute, self.now) {
            Decision::Accepted(accepted) => {
                // Whatever comes out can be saved, and reads back the same.
                let state = &accepted.state;
                assert_eq!(
                    NodeState::parse(&state.to_bytes().unwrap()).as_ref(),
                    Ok(state)
                );
                if let Some(app) = &accepted.app {
                    assert_eq!(AppState::parse(&app.to_bytes().unwrap()).as_ref(), Ok(app));
                }
                Ok(*accepted)
            }
            Decision::Refused(code) => Err(code),
        }
    }

    fn say(&mut self, click: &Click) -> Result<Accepted, Code> {
        self.decide(&click.to_bytes().unwrap())
    }

    fn press(&mut self, verb: Action, app: &str) -> Result<Accepted, Code> {
        let click = self.click(verb, app);
        self.say(&click)
    }

    /// Saves what was accepted, and lets the action end well.
    fn done(&mut self, accepted: Accepted) {
        self.state = accepted.state;
        if let Some(mut app) = accepted.app {
            ended(&mut app, true);
            self.look.up = Some(!app.stopped);
            self.apps.insert(app.app.clone(), app);
        }
    }

    fn app(&mut self, name: &str) -> &mut AppState {
        self.apps.get_mut(name).unwrap()
    }

    fn environment(&mut self) -> &mut Environment {
        let environments = &mut self.policy.as_mut().unwrap().environments;
        environments
            .iter_mut()
            .find(|e| e.name == "production")
            .unwrap()
    }
}

fn open(action: Action) -> Open {
    Open {
        id: None,
        digest: [1; 32],
        action,
        step: Step::Start,
        rseq: 1,
        copy: None,
    }
}

#[test]
fn a_click_that_acts_is_written_down_first() {
    let mut world = World::new();
    let click = world.click(Action::Restart, "shop");
    let bytes = click.to_bytes().unwrap();
    let before = world.apps["shop"].clone();
    let accepted = world.decide(&bytes).unwrap();
    assert_eq!((&accepted.click, accepted.done), (&click, false));
    assert_eq!(accepted.digest, sha256(&bytes).unwrap());
    assert_eq!(
        accepted.state.clicks,
        Some((u32::try_from(NOW / 86_400).unwrap(), 1))
    );
    let used = Used {
        id: click.id.clone(),
        until: NOW + 120,
    };
    assert_eq!(accepted.state.used, vec![used]);
    let app = accepted.app.unwrap();
    let open = app.open.clone().unwrap();
    assert_eq!((open.id, open.digest), (Some(click.id), accepted.digest));
    assert_eq!(
        (open.action, open.step, open.rseq),
        (Action::Restart, Step::Start, 41)
    );
    // Nothing else of the app is another: no version, no port, no approval.
    let same = AppState {
        open: None,
        clicked: Vec::new(),
        ..app.clone()
    };
    assert_eq!((app.clicked, same), (vec![NOW], before));

    let steps = [
        (Action::Update, Step::Fetch),
        (Action::Undo, Step::Copy),
        (Action::Backup, Step::Copy),
        (Action::Stop, Step::Start),
    ];
    for (verb, step) in steps {
        let app = World::new().press(verb, "shop").unwrap().app.unwrap();
        assert_eq!(app.open.unwrap().step, step);
    }
}

#[test]
fn click_twice_is_refused() {
    let mut world = World::new();
    let click = world.click(Action::Restart, "shop");
    let accepted = world.say(&click).unwrap();
    world.done(accepted);
    // As long as it could still be in time, its id is known. After that it is too old.
    for (after, code) in [
        (0, Code::Replayed),
        (120, Code::Replayed),
        (121, Code::Expired),
    ] {
        world.now = NOW + after;
        assert_eq!(world.say(&click), Err(code), "{after}");
    }
    // The same id with other words, and the id of an approval.
    world.now = NOW;
    let other = Click {
        verb: Action::Stop,
        ..click.clone()
    };
    assert_eq!(world.say(&other), Err(Code::Replayed));
    let fresh = world.click(Action::Stop, "shop");
    let used = Used {
        id: fresh.id.clone(),
        until: NOW + 3600,
    };
    world.app("old").used = vec![used];
    assert_eq!(world.say(&fresh), Err(Code::Replayed));

    // An id made ahead of our clock is remembered for as long as it is in time.
    let mut world = World::new();
    let mut ahead = world.click(Action::Restart, "shop");
    ahead.created = NOW + 60;
    let accepted = world.say(&ahead).unwrap();
    world.done(accepted);
    world.now = NOW + 180;
    assert_eq!(world.say(&ahead), Err(Code::Replayed));
    // An old id goes when the next click comes.
    world.now = NOW + 241;
    assert_eq!(
        world
            .press(Action::Restart, "shop")
            .unwrap()
            .state
            .used
            .len(),
        1
    );
}

#[test]
fn click_after_two_minutes_is_refused() {
    for (created, answer) in [
        (NOW - 120, None),
        (NOW - 121, Some(Code::Expired)),
        (NOW + 60, None),
        (NOW + 61, Some(Code::NotYet)),
    ] {
        let mut world = World::new();
        for verb in [Action::Restart, Action::Lock] {
            let click = Click {
                created,
                ..world.click(verb, "shop")
            };
            assert_eq!(world.say(&click).err(), answer, "{created}");
        }
    }
}

/// Whatever the words of a click are, it changes nothing but what its verb is for, and only where the rules have it.
#[test]
fn click_cannot_add_a_power() {
    let verbs = [
        Action::Backup,
        Action::Restart,
        Action::Start,
        Action::Stop,
        Action::Undo,
        Action::Update,
    ];
    let mut world = World::new();
    world.look.up = None;

    // Each verb works only where the environment has that very word.
    for has in verbs {
        world.environment().clicks = sw_docs::v2::policy::Click::ALL
            .iter()
            .copied()
            .filter(|word| word.as_str() == has.as_str())
            .collect();
        for verb in verbs {
            let answer = world.clone().press(verb, "shop").err();
            let wanted = (verb != has).then_some(Code::ClickDenied);
            assert_eq!(answer, wanted, "{verb:?} where {has:?} is allowed");
        }
    }
    // Strict, no such environment, no policy, and a policy of version 1: none of them.
    let strict = Environment::new("production", Set::Strict);
    let mut closed = vec![World::new(), World::new(), World::new(), World::new()];
    *closed[0].environment() = strict;
    closed[1].app("shop").environment = "elsewhere".to_owned();
    closed[2].policy = None;
    closed[3].policy = Some(Policy::read(example("policy").as_bytes()).unwrap());
    for world in &closed {
        for verb in verbs {
            assert_eq!(world.clone().press(verb, "shop"), Err(Code::ClickDenied));
        }
    }

    // An update that needs a touch, by the approval or because the app has the server.
    let by_touch = InForce {
        updates_by_touch: true,
        ..FITS
    };
    let server = InForce {
        server_access: true,
        ..FITS
    };
    for approval in [by_touch, server] {
        let mut world = World::new();
        world.look.in_force = Some(approval);
        assert_eq!(world.press(Action::Update, "shop"), Err(Code::ClickDenied));
        assert!(world.press(Action::Restart, "shop").is_ok());
    }
    // An approval that fits no more, or cannot be read. Stopping and a copy still work.
    for in_force in [
        None,
        Some(InForce {
            fits: false,
            ..FITS
        }),
    ] {
        for verb in verbs {
            let mut world = World::new();
            world.look = Look {
                up: None,
                in_force,
                ..world.look
            };
            let answer = world.press(verb, "shop").err();
            let free = matches!(verb, Action::Stop | Action::Backup);
            assert_eq!(answer, (!free).then_some(Code::PolicyDenied), "{verb:?}");
        }
    }
    // `restart` starts nothing that somebody stopped, so it is no way around a missing `start`.
    let mut world = World::new();
    world.app("shop").stopped = true;
    world.look.up = Some(false);
    assert_eq!(world.press(Action::Restart, "shop"), Err(Code::NothingToDo));

    // The words for more do not exist: a click for `deploy`, or with one more key, is no click.
    let text = String::from_utf8(world.click(Action::Start, "shop").to_bytes().unwrap()).unwrap();
    for verb in ["deploy", "remove", "restore", "unlock", "move-back"] {
        let other = text.replace("verb = start", &format!("verb = {verb}"));
        assert_eq!(world.decide(other.as_bytes()), Err(Code::BadFormat));
    }
    let more = text.replace("app = shop\n", "app = shop\nport = 443\n");
    assert_eq!(world.decide(more.as_bytes()), Err(Code::BadFormat));
}

/// Without the filter no app of today starts, by whomever it is asked, and each can still be stopped and copied. An app
/// of 0.1.0 goes on (C9 9.4).
#[test]
fn without_the_filter_nothing_new_starts() {
    let starts = [Action::Start, Action::Restart, Action::Update, Action::Undo];
    for verb in starts.into_iter().chain([Action::Stop, Action::Backup]) {
        let mut world = World::new();
        world.look.no_filter = true;
        let refused = starts.contains(&verb);
        let code = refused.then_some(Code::NoFilter);
        assert_eq!(world.press(verb, "shop").err(), code, "{verb:?}");
        assert_eq!(world.root(verb).err(), code, "{verb:?}");
    }
    let mut world = World::new();
    world.look.no_filter = true;
    assert!(world.press(Action::Restart, "old").is_ok());
}

/// The approval in force is read again with today's rules at every click. Once the owners take away something that it
/// needs, nothing brings the app to life again, and it can still be stopped.
#[test]
fn click_needs_a_fitting_approval() {
    type Narrower = fn(&mut Policy);
    let approval = Approval::parse(example("intent-2").as_bytes()).unwrap();
    let Ask::App(_, Change::Deploy(deploy)) = &approval.ask else {
        panic!("{approval:?}")
    };
    let changes: [(&str, Narrower); 5] = [
        ("nothing", |_| {}),
        ("the registry", |p| {
            p.registries = vec!["ghcr.io".to_owned()];
        }),
        ("the rights", |p| p.environments[0].rights = Rights::None),
        ("the waiting time", |p| {
            p.environments[0].wait_days_min = 90;
        }),
        ("a limit that must be named", |p| {
            p.environments[0].memory_named = true;
        }),
    ];
    for (what, narrower) in changes {
        let mut world = World::new();
        let policy = world.policy.as_mut().unwrap();
        narrower(policy);
        world.look.in_force = Some(InForce::of(policy, "production", deploy));
        for verb in [Action::Restart, Action::Update, Action::Undo] {
            let expected = (what != "nothing").then_some(Code::PolicyDenied);
            let answer = world.clone().press(verb, "shop").err();
            assert_eq!(answer, expected, "{what}: {verb:?}");
        }
        assert!(world.press(Action::Stop, "shop").is_ok(), "{what}");
    }
}

#[test]
fn click_on_a_locked_server() {
    let mut world = World::new();
    world.state.locked = Some(NOW - 1000);
    for verb in VERBS {
        let answer = world.clone().press(verb, "shop");
        match verb {
            // It only takes away.
            Action::SelfOff => assert!(answer.unwrap().app.unwrap().self_off),
            Action::Lock => assert_eq!(answer, Err(Code::NothingToDo)),
            _ => assert_eq!(answer, Err(Code::Locked), "{verb:?}"),
        }
    }
}

#[test]
fn lock_always_works() {
    // No rules, no room to remember an id, no clicks left, four actions at work, an app that is damaged.
    let mut world = World::new();
    world.policy = None;
    world.state.clicks = Some((u32::try_from(NOW / 86_400).unwrap(), SERVER_DAY));
    world.state.used = (0..1000)
        .map(|n| Used {
            id: format!("1k2f9qxm4a8b6c3d5e1g0h{n:04}"),
            until: NOW + 60,
        })
        .collect();
    world.running = ["a", "b", "c", "d"].map(str::to_owned).into();
    world.damaged = ["shop".to_owned()].into();
    for _ in 0..40 {
        let _ = world.press(Action::Restart, "shop");
    }
    let accepted = world.press(Action::Lock, "").unwrap();
    assert!(accepted.done && accepted.app.is_none());
    assert_eq!(accepted.state.locked, Some(NOW));
    // Nothing else changed.
    let unlocked = NodeState {
        locked: None,
        ..accepted.state
    };
    assert_eq!(unlocked, world.state);
}

#[test]
fn second_lock_keeps_the_time() {
    let mut world = World::new();
    let first = world.press(Action::Lock, "").unwrap();
    world.done(first);
    world.now = NOW + 50;
    assert_eq!(world.press(Action::Lock, ""), Err(Code::NothingToDo));
    let mut state = world.state.clone();
    assert_eq!(click::lock(&mut state, NOW + 50), Err(Code::NothingToDo));
    assert_eq!(state.locked, Some(NOW));
    // An `unlock` for another lock ends nothing.
    assert_eq!(
        click::unlock(&mut state, Some(NOW - 1)),
        Err(Code::NothingToDo)
    );
    assert_eq!(state.locked, Some(NOW));
    assert_eq!(click::unlock(&mut state, Some(NOW)), Ok(()));
    assert_eq!(click::unlock(&mut state, None), Err(Code::NothingToDo));
    click::lock(&mut state, NOW + 60).unwrap();
    assert_eq!(click::unlock(&mut state, None), Ok(()));
    assert_eq!(state.locked, None);
}

/// Restarts `shop` every `apart` seconds until it is refused, and gives how many went.
fn restarts(world: &mut World, apart: u64) -> usize {
    for went in 0.. {
        match world.press(Action::Restart, "shop") {
            Ok(accepted) => world.done(accepted),
            Err(code) => {
                assert_eq!(code, Code::Rate);
                return went;
            }
        }
        world.now += apart;
    }
    unreachable!()
}

#[test]
fn too_many_clicks() {
    // One app: 10 in ten minutes, also when they all come in one second, and 60 in a day.
    let mut world = World::new();
    assert_eq!(restarts(&mut world, 0), 10);
    // Written one second apart, so the last ones count a few seconds longer.
    world.now = NOW + 599;
    assert_eq!(world.press(Action::Restart, "shop"), Err(Code::Rate));
    world.now = NOW + 610;
    assert_eq!(restarts(&mut world, 0), 10);
    let mut world = World::new();
    assert_eq!(restarts(&mut world, 59), 10);
    let mut world = World::new();
    assert_eq!(restarts(&mut world, 60), 60);
    let mut world = World::new();
    assert_eq!(restarts(&mut world, 300), 60);
    assert!(world.now < NOW + 86_400);
    world.now = NOW + 86_400;
    assert!(world.press(Action::Restart, "shop").is_ok());

    // `stop` is not counted, and never stopped by a limit.
    let mut world = World::new();
    restarts(&mut world, 0);
    let stopped = world.press(Action::Stop, "shop").unwrap();
    assert_eq!(
        stopped.app.as_ref().unwrap().clicked,
        world.apps["shop"].clicked
    );
    assert_eq!(stopped.state.clicks, world.state.clicks);
    world.done(stopped);
    // And the second one changes nothing, so it leaves no receipt.
    assert_eq!(world.press(Action::Stop, "shop"), Err(Code::NothingToDo));

    // The server: 30 in a minute, whichever apps they are for.
    let mut world = World::new();
    for n in 0..40 {
        let name = format!("app-{n}");
        world.apps.insert(name.clone(), app(&name, 2));
        let answer = world.press(Action::Restart, &name);
        assert_eq!(answer.is_ok(), n < 30, "{n}");
        if let Ok(accepted) = answer {
            world.done(accepted);
        }
    }
    world.now += 59;
    assert_eq!(world.press(Action::Restart, "app-39"), Err(Code::Rate));
    world.now += 1;
    assert!(world.press(Action::Restart, "app-39").is_ok());

    // And 2,000 a day, which a restart of the helper does not forget.
    let mut world = World::new();
    let today = u32::try_from(NOW / 86_400).unwrap();
    world.state.clicks = Some((today, SERVER_DAY - 1));
    let last = world.press(Action::Restart, "shop").unwrap();
    world.done(last);
    assert_eq!(world.press(Action::Restart, "old"), Err(Code::Rate));
    world.now = u64::from(today + 1) * 86_400;
    let first = world.press(Action::Restart, "old").unwrap();
    assert_eq!(first.state.clicks, Some((today + 1, 1)));

    // Times that a wrong clock wrote do not close the app for a year.
    let mut world = World::new();
    world.app("shop").clicked = (1..=60).map(|n| NOW + 31_536_000 + n).collect();
    let app = world.press(Action::Restart, "shop").unwrap().app.unwrap();
    assert_eq!(app.clicked, vec![NOW]);
}

#[test]
fn nothing_to_do_leaves_nothing() {
    let day = 86_400;
    type Set = fn(&mut World);
    let cases: [(Action, &str, Code, Set); 12] = [
        (Action::Start, "shop", Code::NothingToDo, |_| {}),
        (Action::Stop, "shop", Code::NothingToDo, |w| {
            w.app("shop").stopped = true;
            w.look.up = Some(false);
        }),
        (Action::Update, "shop", Code::NothingReady, |w| {
            w.look.ready = false
        }),
        (Action::Undo, "shop", Code::NothingToUndo, |w| {
            w.app("shop").undo_until = None
        }),
        (Action::Undo, "shop", Code::NothingToUndo, |w| {
            w.app("shop").undo_until = Some(NOW - 1)
        }),
        (Action::Backup, "shop", Code::CopiesFull, |w| {
            let copy = |n| DataCopy {
                time: NOW + n,
                why: CopyReason::Backup,
                mb: 1,
                approval: [4; 32],
            };
            w.app("shop").copies = (0..5).map(copy).collect();
        }),
        (Action::SelfOff, "shop", Code::NothingToDo, |w| {
            w.app("shop").self_off = true
        }),
        // An app of 0.1.0 takes three verbs, and has nothing for the others.
        (Action::Update, "old", Code::NothingReady, |_| {}),
        (Action::Undo, "old", Code::NothingToUndo, |_| {}),
        (Action::Backup, "old", Code::NothingToDo, |_| {}),
        (Action::SelfOff, "old", Code::NothingToDo, |_| {}),
        (Action::Restart, "none", Code::UnknownApp, |_| {}),
    ];
    for (verb, name, code, set) in cases {
        let mut world = World::new();
        set(&mut world);
        assert_eq!(world.press(verb, name), Err(code), "{verb:?} {name}");
    }
    // What failed can be started, and what runs although somebody stopped it can be stopped.
    let mut world = World::new();
    world.look.up = Some(false);
    assert!(world.press(Action::Start, "shop").is_ok());
    world.app("shop").stopped = true;
    world.look.up = Some(true);
    assert!(world.press(Action::Stop, "shop").is_ok());
    // A removed app is not there, also when its data is.
    let mut world = World::new();
    world.app("shop").removed = Some(NOW - day);
    world.app("shop").data_kept = true;
    for verb in [Action::Start, Action::SelfOff] {
        assert_eq!(world.press(verb, "shop"), Err(Code::UnknownApp));
    }
}

/// Its first deploy failed, so it has a name and no container.
#[test]
fn an_app_that_never_ran_is_unknown() {
    let mut world = World::new();
    world.app("old").runs.clear();
    for verb in [Action::Start, Action::Stop, Action::Restart] {
        assert_eq!(world.press(verb, "old"), Err(Code::UnknownApp));
    }
}

#[test]
fn an_app_of_0_1_0_takes_three_verbs() {
    let mut world = World::new();
    // It has no approval in force.
    world.look.in_force = None;
    let stopped = world.press(Action::Stop, "old").unwrap();
    world.done(stopped);
    assert!(world.apps["old"].stopped);
    let started = world.press(Action::Start, "old").unwrap();
    world.done(started);
    assert!(!world.apps["old"].stopped && world.apps["old"].form == 1);
    let restarted = world.press(Action::Restart, "old").unwrap();
    world.done(restarted);
    assert_eq!(world.apps["old"].open, None);
}

#[test]
fn one_action_for_an_app_and_four_at_once() {
    let mut world = World::new();
    world.app("shop").open = Some(open(Action::Restart));
    world.running = ["shop".to_owned()].into();
    assert_eq!(world.press(Action::Stop, "shop"), Err(Code::Busy));
    assert!(world.press(Action::Stop, "old").is_ok());
    world.running = ["a", "b", "c", "shop"].map(str::to_owned).into();
    assert_eq!(world.press(Action::Stop, "old"), Err(Code::Busy));
    // No room to remember the id.
    let mut world = World::new();
    world.state.used = (0..1000)
        .map(|n| Used {
            id: format!("1k2f9qxm4a8b6c3d5e1g0h{n:04}"),
            until: NOW,
        })
        .collect();
    assert_eq!(world.press(Action::Stop, "old"), Err(Code::Busy));
    assert!(world.press(Action::SelfOff, "shop").is_ok());
    world.now += 61;
    assert!(world.press(Action::Stop, "old").is_ok());
}

/// An app that is being started still counts as stopped. The answer is that something runs, and not that it is stopped.
#[test]
fn busy_comes_before_nothing_to_do() {
    let mut world = World::new();
    world.app("shop").stopped = true;
    world.app("shop").open = Some(open(Action::Start));
    world.look.up = Some(false);
    for verb in [Action::Restart, Action::Stop, Action::Start] {
        assert_eq!(world.press(verb, "shop"), Err(Code::Busy), "{verb:?}");
        assert_eq!(world.root(verb), Err(Code::Busy), "{verb:?}");
    }
    world.app("shop").open = None;
    assert_eq!(world.press(Action::Restart, "shop"), Err(Code::NothingToDo));
}

#[test]
fn a_damaged_app_can_only_be_stopped() {
    let mut world = World::new();
    world.apps.remove("shop");
    world.damaged = ["shop".to_owned()].into();
    for verb in VERBS {
        let answer = world.clone().press(verb, "shop");
        match verb {
            Action::Lock => assert!(answer.is_ok()),
            Action::Stop => {
                let accepted = answer.unwrap();
                assert!(accepted.app.is_none() && !accepted.done);
            }
            _ => assert_eq!(answer, Err(Code::PolicyDenied), "{verb:?}"),
        }
    }
    world.look.up = Some(false);
    assert_eq!(world.press(Action::Stop, "shop"), Err(Code::NothingToDo));
    // The others go on.
    assert!(world.press(Action::Restart, "old").is_ok());
}

#[test]
fn a_container_in_docker_is_not_known_yet() {
    let mut world = World::new();
    let click = Click {
        target: Target::Docker([7; 32]),
        ..world.click(Action::Stop, "")
    };
    assert_eq!(world.say(&click), Err(Code::UnknownApp));
}

/// Each refusal, on a server where all later ones hold too: the first wins.
#[test]
fn the_order_of_the_checks() {
    let mut world = World::new();
    // The last one: four others are at work on the server.
    world.running = ["a", "b", "c", "d"].map(str::to_owned).into();
    let click = world.click(Action::Start, "shop");
    let mut reached = vec![world.say(&click).unwrap_err()];
    type Break = fn(&mut World);
    // From the last check to the first. Each is broken on top of those after it.
    let breaks: [Break; 8] = [
        |w| w.app("shop").open = Some(open(Action::Restart)),
        |w| w.look.in_force = None,
        |w| w.environment().clicks = Vec::new(),
        |w| {
            w.apps.remove("shop");
        },
        |w| w.state.clicks = Some((u32::try_from(NOW / 86_400).unwrap(), SERVER_DAY)),
        |w| w.state.locked = Some(NOW),
        |w| {
            let id = "7k2f9qxm4a8b6c3d5e1g0h0001".to_owned();
            w.state.used = vec![Used {
                id,
                until: NOW + 120,
            }];
        },
        |w| w.now += 121,
    ];
    for harm in breaks {
        harm(&mut world);
        reached.push(world.say(&click).unwrap_err());
    }
    let far = Click {
        created: world.now + 61,
        ..click.clone()
    };
    assert_eq!(world.say(&far), Err(Code::NotYet));
    let other = Click {
        node: "app-2".to_owned(),
        ..click.clone()
    };
    reached.push(world.say(&other).unwrap_err());
    let text = String::from_utf8(other.to_bytes().unwrap()).unwrap();
    let version = text.replace("version = 1", "version = 2");
    reached.push(world.decide(version.as_bytes()).unwrap_err());
    reached.push(world.decide(text.trim_end().as_bytes()).unwrap_err());
    reached.push(world.decide(&[b'a'; 513]).unwrap_err());
    reached.reverse();
    assert_eq!(
        reached,
        [
            Code::TooLarge,
            Code::BadFormat,
            Code::BadVersion,
            Code::WrongNode,
            Code::Expired,
            Code::Replayed,
            Code::Locked,
            Code::Rate,
            Code::UnknownApp,
            Code::ClickDenied,
            Code::PolicyDenied,
            Code::Busy,
            Code::NothingToDo,
        ]
    );
    assert!(reached.iter().all(|code| Code::CLICK.contains(code)));
}

/// C2 9.5: at night an app takes a version by itself when its approval says so. No click is counted, and a lock does
/// not end it.
#[test]
fn an_update_by_itself() {
    let itself = InForce {
        updates_by_itself: true,
        ..FITS
    };
    let with = |change: &dyn Fn(&mut World)| {
        let mut world = World::new();
        world.look.in_force = Some(itself);
        change(&mut world);
        world.night("shop")
    };
    let busy = |world: &mut World, count: usize| {
        world.running = (0..count).map(|n| format!("other-{n}")).collect();
    };
    assert_eq!(with(&|_| ()), Ok(()));
    assert_eq!(with(&|w| w.state.locked = Some(NOW)), Ok(()));
    assert_eq!(
        with(&|w| w.state.clicks = Some((20_833, SERVER_DAY))),
        Ok(())
    );
    assert_eq!(with(&|w| w.look.up = Some(false)), Ok(()));
    assert_eq!(with(&|w| busy(w, 3)), Ok(()));

    let no = |code, change: &dyn Fn(&mut World)| assert_eq!(with(change), Err(code));
    no(Code::ClickDenied, &|w| w.look.in_force = Some(FITS));
    no(Code::ClickDenied, &|w| w.app("shop").self_off = true);
    no(Code::PolicyDenied, &|w| w.look.in_force = None);
    no(Code::PolicyDenied, &|w| {
        w.look.in_force = Some(InForce {
            fits: false,
            ..itself
        });
    });
    no(Code::UnknownApp, &|w| w.app("shop").removed = Some(NOW));
    no(Code::UnknownApp, &|w| w.app("shop").runs.clear());
    no(Code::UnknownApp, &|w| w.apps.clear());
    no(Code::NothingReady, &|w| w.look.ready = false);
    no(Code::NoFilter, &|w| w.look.no_filter = true);
    no(Code::Busy, &|w| busy(w, 4));
    no(Code::Busy, &|w| {
        w.running.insert("shop".to_owned());
    });
}
