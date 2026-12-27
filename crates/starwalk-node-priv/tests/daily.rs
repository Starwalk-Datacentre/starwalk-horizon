#![cfg(test)]
//! What people do every day with an app of today, through the real helper: update, undo, start, stop and restart, with a
//! click, with a signed approval and as root (contracts C2 3.1, 3.8, 3.11 and 9, C10 5 and 6.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{START, World, lead, policy, says, until};
use starwalk_node_priv::plan::UNDO;
use starwalk_node_priv::server::Timing;
use sw_docs::v2::approval::{Approval, Ask, Change, Deploy, Health};
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Environment, Set};
use sw_docs::v2::receipt::{Kind, Receipt};
use sw_docs::v2::{Action, State, Step, Version};
use sw_text::{InnerPort, Source, VersionLine};

const DAY: u64 = 86_400;
const WEB: &str = "registry.example.com/team/web";
const DB: &str = "registry.example.com/team/db";

/// An app of two containers, `db` and `web`, each on 1.0.1 of its line. New versions wait three days.
fn app() -> Deploy {
    let example =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples/intent-2");
    let approval = Approval::parse(&fs::read(example).unwrap()).unwrap();
    let Ask::App(_, Change::Deploy(mut deploy)) = approval.ask else {
        panic!("the example is a deploy");
    };
    let web = &mut deploy.containers[0];
    web.image = Source {
        registry: "registry.example.com".to_owned(),
        path: "team/web".to_owned(),
    };
    web.line = Some(VersionLine::parse("1.*.*").unwrap());
    web.version = Some("1.0.1".to_owned());
    web.digest = Some([1; 32]);
    let mut db = web.clone();
    db.name = "db".to_owned();
    db.image.path = "team/db".to_owned();
    // Another number, so that the two are not one publisher's version that moves together.
    db.version = Some("1.5.1".to_owned());
    db.digest = Some([11; 32]);
    db.ports.clear();
    db.health = Some(Health::Running);
    deploy.containers.insert(0, db);
    *deploy
}

/// A server on which the app runs, signed and deployed.
fn server() -> World {
    let mut world = World::enrolled();
    world.stop();
    let mut rules = policy();
    for environment in &mut rules.environments {
        *environment = Environment::new(&environment.name, Set::Normal);
    }
    world.write_policy(&rules);
    world.timing = Timing {
        looks: Duration::ZERO,
        ..Timing::default()
    };
    world.shelf.put(WEB, "1.0.1", 1);
    world.shelf.put(DB, "1.5.1", 11);
    world.start();
    sign(&mut world, Change::Deploy(Box::new(app()))).unwrap();
    world.ends("web");
    assert_eq!(world.newest().result, "applied");
    forget(&world);
    world
}

fn forget(world: &World) {
    world.ground.asked();
    world.ground.changes.lock().unwrap().clear();
    world.ground.tidied.lock().unwrap().clear();
    world.ground.kept_for_undo.lock().unwrap().clear();
    world.ground.brought_back.lock().unwrap().clear();
}

/// Has a change of the app signed and sent.
fn sign(world: &mut World, change: Change) -> Result<(), String> {
    let state = world.layout.state_dir.join("apps").join("web");
    let now = state.exists().then(|| world.app("web"));
    let generation = now.as_ref().map_or(1, |now| now.generation + 1);
    let mut approval = world.changes("web", generation, change);
    if let Ask::App(of, _) = &mut approval.ask {
        of.base = now.and_then(|now| now.approval);
    }
    let parts = world.signed_by(&lead(), &approval)?;
    match parts.len() {
        1 => Ok(()),
        _ => Err(world.receipt(&parts).code),
    }
}

/// A new version in the registry, which has waited long enough.
fn publish(world: &World, source: &str, tag: &str, content: u8) {
    world.shelf.put(source, tag, content);
    look(world);
    later(world, 3 * DAY);
}

fn look(world: &World) {
    world
        .agent(Verb::Look, &Hcall::default(), Vec::new())
        .unwrap();
}

fn later(world: &World, seconds: u64) {
    world.system.now.fetch_add(seconds, Ordering::SeqCst);
}

fn press(world: &mut World, verb: Action) -> Result<Receipt, String> {
    world.press(verb, "web")?;
    world.ends("web");
    Ok(world.newest())
}

/// The versions that are ready, as the report says it.
fn ready(world: &World) -> Vec<String> {
    let ready = world.reported("web").ready.into_iter();
    ready.map(|found| found.version.tag).collect()
}

/// What each container runs: the first byte of its content.
fn runs(app: &AppState) -> Vec<u8> {
    app.runs.iter().map(|runs| runs.digest[0]).collect()
}

fn before(app: &AppState) -> Vec<u8> {
    app.before.iter().map(|runs| runs.digest[0]).collect()
}

fn not_again(app: &AppState) -> Vec<(String, u8)> {
    let all = app.not_again.iter();
    all.map(|v| (v.tag.clone(), v.digest[0])).collect()
}

fn write(world: &World, app: &AppState) {
    let file = world.layout.state_dir.join("apps").join(&app.app);
    fs::write(file, app.to_bytes().unwrap()).unwrap();
}

fn breaks(world: &World, yes: bool) {
    let mut broken = world.ground.broken.lock().unwrap();
    broken.clear();
    broken.extend(yes.then(|| "web".to_owned()));
}

/// One press takes the ready version of each container. The approval, its settings and the ports are the same as before.
#[test]
fn one_press_updates_an_app() {
    let mut world = server();
    let was = world.app("web");
    assert_eq!(runs(&was), [11, 1]);
    assert_eq!(
        world.press(Action::Update, "web"),
        Err("nothing_ready".to_owned())
    );
    world.shelf.put(WEB, "1.0.2", 2);
    look(&world);
    let first_seen = START;
    later(&world, 3 * DAY - 1);
    assert_eq!(
        world.press(Action::Update, "web"),
        Err("nothing_ready".to_owned())
    );
    later(&world, 1);
    assert_eq!(ready(&world), ["1.0.2"]);
    let at = START + 3 * DAY;
    let receipt = press(&mut world, Action::Update).unwrap();

    assert_eq!(says(&receipt), (Kind::Click, "applied", "ok"));
    assert_eq!(receipt.action, Some(Action::Update));
    assert_eq!(receipt.approval, was.approval);
    assert_eq!(receipt.undo_until, Some(at + UNDO));
    let now = world.app("web");
    assert_eq!((runs(&now), before(&now)), (vec![11, 2], vec![11, 1]));
    assert_eq!(receipt.images, now.runs);
    let web = &now.runs[1];
    assert_eq!((web.tag.as_deref(), web.seen), (Some("1.0.2"), first_seen));
    assert_eq!(now.undo_until, Some(at + UNDO));
    assert_eq!(world.reported("web").undo_until, Some(at + UNDO));
    assert_eq!(
        (now.approval, now.generation, &now.ports),
        (was.approval, was.generation, &was.ports)
    );
    let change = world.ground.changes.lock().unwrap()[0].clone();
    assert_eq!(change.new.generation, was.generation);
    assert_eq!(change.new.ports, was.ports);
    assert_ne!(change.check_ports[0].host, was.ports[0].host);
    assert!(!change.rests);
    // Only what is new is fetched, and by its name.
    let by_name: Vec<(&str, &str)> = change
        .by_name
        .iter()
        .map(|(container, tag)| (container.as_str(), tag.as_str()))
        .collect();
    assert_eq!(by_name, [("web", "1.0.2")]);
    // The images from before stay for an undo.
    assert_eq!(
        *world.ground.kept_for_undo.lock().unwrap(),
        [[[11; 32], [1; 32]]]
    );
    assert_eq!(
        world.press(Action::Update, "web"),
        Err("nothing_ready".to_owned())
    );
}

/// One step back, and no more. What was left is not taken again by a click, but a person can take it.
#[test]
fn undo_goes_one_step_back() {
    let mut world = server();
    assert_eq!(
        world.press(Action::Undo, "web"),
        Err("nothing_to_undo".to_owned())
    );
    publish(&world, WEB, "1.0.2", 2);
    press(&mut world, Action::Update).unwrap();
    let was = world.app("web");
    let receipt = press(&mut world, Action::Undo).unwrap();
    assert_eq!(says(&receipt), (Kind::Click, "applied", "ok"));
    assert_eq!((receipt.approval, receipt.undo_until), (was.approval, None));
    let now = world.app("web");
    assert_eq!((runs(&now), before(&now)), (vec![11, 1], Vec::new()));
    assert_eq!(now.undo_until, None);
    // Only of the container that changed.
    assert_eq!(not_again(&now), [("1.0.2".to_owned(), 2)]);
    {
        let changes = world.ground.changes.lock().unwrap();
        assert!(changes[1].by_name.is_empty(), "its image is here");
        // When this fails, the version that is left has to come back.
        assert_eq!(changes[1].held.undo, [[11; 32], [1; 32]]);
        let kept = world.ground.kept_for_undo.lock().unwrap();
        assert!(kept[1].is_empty());
    }
    assert_eq!(
        world.press(Action::Undo, "web"),
        Err("nothing_to_undo".to_owned())
    );
    look(&world);
    assert!(ready(&world).is_empty());
    assert_eq!(
        world.press(Action::Update, "web"),
        Err("nothing_ready".to_owned())
    );

    let version = Version {
        container: "web".to_owned(),
        tag: "1.0.2".to_owned(),
        digest: [2; 32],
    };
    sign(&mut world, Change::Update(vec![version])).unwrap();
    world.ends("web");
    assert_eq!(says(&world.newest()), (Kind::Intent, "applied", "ok"));
    let now = world.app("web");
    assert_eq!((runs(&now), before(&now)), (vec![11, 2], vec![11, 1]));
    assert_eq!(now.runs[1].seen, START, "it was seen long ago");
    assert!(now.not_again.is_empty());
    assert_eq!(now.approval, was.approval, "the deploy is what is in force");
    // A person named the content, so it is fetched by it.
    assert!(
        world.ground.changes.lock().unwrap()[2].by_name.is_empty(),
        "by content"
    );
    sign(&mut world, Change::Undo).unwrap();
    world.ends("web");
    assert_eq!(runs(&world.app("web")), [11, 1]);
}

/// A person takes a version that this server has never seen, without any wait.
#[test]
fn take_it_now() {
    let mut world = server();
    let take = |container: &str, tag: &str, content| Version {
        container: container.to_owned(),
        tag: tag.to_owned(),
        digest: [content; 32],
    };
    later(&world, 500);
    let both = vec![take("db", "1.5.2", 12), take("web", "1.0.1", 1)];
    sign(&mut world, Change::Update(both)).unwrap();
    world.ends("web");
    let app = world.app("web");
    assert_eq!(runs(&app), [12, 1]);
    // Now, and what runs already keeps its time.
    assert_eq!((app.runs[0].seen, app.runs[1].seen), (START + 500, START));
    for (take, code) in [
        (vec![take("web", "1.0.1", 1)], "nothing_to_do"),
        (vec![take("other", "1.0.1", 1)], "nothing_ready"),
        (Vec::new(), "nothing_ready"),
    ] {
        let refused = sign(&mut world, Change::Update(take));
        assert_eq!(refused, Err(code.to_owned()));
    }
    // Without `take` it is what a click does.
    publish(&world, WEB, "1.0.2", 2);
    sign(&mut world, Change::Update(Vec::new())).unwrap();
    world.ends("web");
    assert_eq!(runs(&world.app("web")), [12, 2]);
}

/// A version that fails stays away until a higher one runs, and what one could go back to is still there.
#[test]
fn a_failed_update_is_not_offered_again() {
    let mut world = server();
    publish(&world, WEB, "1.0.2", 2);
    press(&mut world, Action::Update).unwrap();
    publish(&world, WEB, "1.0.3", 3);
    let was = world.app("web");
    world
        .ground
        .broken_beside
        .lock()
        .unwrap()
        .insert("web".to_owned());
    // The stand-in names the first container, and that one did not change: something else is wrong with it.
    let receipt = press(&mut world, Action::Update).unwrap();
    assert_eq!(
        says(&receipt),
        (Kind::Click, "rolled_back", "health_failed")
    );
    assert_eq!(receipt.container.as_deref(), Some("db"));
    assert_eq!(receipt.undo_until, was.undo_until);
    let now = world.app("web");
    assert_eq!((&now.runs, &now.before), (&was.runs, &was.before));
    assert!(now.not_again.is_empty());
    assert_eq!(ready(&world), ["1.0.3"]);

    publish(&world, DB, "1.5.2", 12);
    press(&mut world, Action::Update).unwrap();
    let now = world.app("web");
    assert_eq!(not_again(&now), [("1.5.2".to_owned(), 12)]);
    assert_eq!(ready(&world), ["1.0.3"]);
    world.ground.broken_beside.lock().unwrap().clear();
    press(&mut world, Action::Update).unwrap();
    assert_eq!(runs(&world.app("web")), [11, 3]);
    assert_eq!(
        not_again(&world.app("web")),
        [("1.5.2".to_owned(), 12)],
        "a higher one of another container says nothing"
    );
    publish(&world, DB, "1.5.3", 13);
    press(&mut world, Action::Update).unwrap();
    let now = world.app("web");
    assert_eq!((runs(&now), before(&now)), (vec![13, 3], vec![11, 3]));
    assert!(now.not_again.is_empty());
    // An undo that fails says nothing about the version that people went back from, and can be tried again.
    breaks(&world, true);
    let receipt = press(&mut world, Action::Undo).unwrap();
    assert_eq!(says(&receipt), (Kind::Click, "rolled_back", "start_failed"));
    let same = world.app("web");
    assert_eq!((same.runs, same.before), (now.runs, now.before));
    assert!(same.not_again.is_empty() && same.undo_until == now.undo_until);
}

/// Under the name was something else than the registry had said. It is no version until the next look, and then its time
/// begins.
#[test]
fn another_content_begins_to_wait() {
    let mut world = server();
    publish(&world, WEB, "1.0.2", 2);
    // So that the server does not look by itself in between.
    look(&world);
    world.shelf.put(WEB, "1.0.2", 3);
    world.ground.other_content.store(true, Ordering::SeqCst);
    let receipt = press(&mut world, Action::Update).unwrap();
    assert_eq!(
        says(&receipt),
        (Kind::Click, "rolled_back", "digest_mismatch")
    );
    assert!(world.app("web").not_again.is_empty());
    assert!(ready(&world).is_empty());
    assert_eq!(
        world.press(Action::Update, "web"),
        Err("nothing_ready".to_owned())
    );
    look(&world);
    let waits = world.reported("web").waiting;
    assert_eq!(
        (waits[0].version.digest[0], waits[0].seen),
        (3, START + 3 * DAY)
    );
}

/// `update` and `undo` do not start an app that somebody stopped.
#[test]
fn a_stopped_app_stays_stopped() {
    let mut world = server();
    publish(&world, WEB, "1.0.2", 2);
    press(&mut world, Action::Stop).unwrap();
    for (verb, content) in [(Action::Update, 2), (Action::Undo, 1)] {
        let receipt = press(&mut world, verb).unwrap();
        assert_eq!(says(&receipt), (Kind::Click, "applied", "ok"));
        assert!(world.ground.changes.lock().unwrap().last().unwrap().rests);
        let app = world.app("web");
        assert!(app.stopped);
        assert_eq!(runs(&app), [11, content]);
        assert!(!world.ground.is_up("web.web"));
        assert_eq!(world.reported("web").state, State::Stopped);
    }
    press(&mut world, Action::Start).unwrap();
    assert!(world.ground.is_up("web.web") && !world.app("web").stopped);
}

/// After seven days the way back is over, and the old images go by themselves.
#[test]
fn the_time_of_an_undo_ends() {
    let mut world = server();
    publish(&world, WEB, "1.0.2", 2);
    press(&mut world, Action::Update).unwrap();
    forget(&world);
    later(&world, UNDO);
    assert!(world.app("web").undo_until.is_some());
    world.system.synced.store(false, Ordering::SeqCst);
    world.restart();
    later(&world, 1);
    // Nobody believes a clock that is not right.
    std::thread::sleep(Duration::from_millis(1300));
    assert!(world.app("web").undo_until.is_some());
    world.system.synced.store(true, Ordering::SeqCst);
    world.restart();
    until("it is still there", || {
        !world.ground.kept_for_undo.lock().unwrap().is_empty()
    });
    let app = world.app("web");
    assert_eq!((app.undo_until, before(&app)), (None, Vec::new()));
    assert_eq!(runs(&app), [11, 2]);
    assert!(world.ground.kept_for_undo.lock().unwrap()[0].is_empty());
    until("still busy", || {
        world.press(Action::Undo, "web") == Err("nothing_to_undo".to_owned())
    });
}

/// `start`, `stop` and `restart` of an app of today: with a click, signed, and as root.
#[test]
fn the_daily_actions_of_an_app_of_today() {
    let mut world = server();
    let up = |world: &World| world.ground.is_up("web.web") && world.ground.is_up("web.db");
    for way in ["click", "signed", "root"] {
        for (verb, stopped) in [
            (Action::Stop, true),
            (Action::Start, false),
            (Action::Restart, false),
        ] {
            let what = format!("{way} {}", verb.as_str());
            match way {
                "click" => drop(world.press(verb, "web").unwrap()),
                "signed" => {
                    let change = match verb {
                        Action::Stop => Change::Stop,
                        Action::Start => Change::Start,
                        _ => Change::Restart,
                    };
                    sign(&mut world, change).unwrap();
                }
                _ => {
                    let receipt = world.act(verb, Target::App("web".to_owned())).unwrap();
                    assert_eq!(receipt.result, "applied", "{what}");
                }
            }
            world.ends("web");
            let receipt = world.newest();
            assert_eq!(
                (receipt.action, receipt.result.as_str()),
                (Some(verb), "applied"),
                "{what}"
            );
            assert_eq!(
                world.ground.asked(),
                [format!("{} web", verb.as_str())],
                "{what}"
            );
            assert_eq!(world.app("web").stopped, stopped, "{what}");
            assert_eq!(up(&world), !stopped, "{what}");
        }
    }
}

/// An app that does not start: one that was stopped is stopped again. One that should run stays switched on, so that the
/// server goes on trying.
#[test]
fn an_app_of_today_that_does_not_start() {
    let mut world = server();
    breaks(&world, true);
    let receipt = press(&mut world, Action::Restart).unwrap();
    assert_eq!(says(&receipt), (Kind::Click, "failed", "start_failed"));
    assert_eq!(receipt.container.as_deref(), Some("db"));
    assert!(!world.app("web").stopped);
    press(&mut world, Action::Stop).unwrap();
    let receipt = press(&mut world, Action::Start).unwrap();
    assert_eq!(says(&receipt), (Kind::Click, "rolled_back", "start_failed"));
    let app = world.app("web");
    assert!(app.stopped && app.not_again.is_empty());
}

/// The helper dies in the middle of what people do every day. The app is as it was before, there is one receipt, and the
/// way back to the version before is still open.
#[test]
fn a_crash_in_each_step_of_every_day() {
    let steps: &[(Action, &[Step])] = &[
        (
            Action::Update,
            &[Step::Fetch, Step::Start, Step::Check, Step::Back],
        ),
        (
            Action::Undo,
            &[Step::Fetch, Step::Start, Step::Check, Step::Back],
        ),
        (Action::Start, &[Step::Start, Step::Check, Step::Back]),
        (Action::Restart, &[Step::Start, Step::Check]),
        (Action::Stop, &[Step::Start]),
    ];
    for (verb, steps) in steps {
        for step in *steps {
            let what = format!("{} {}", verb.as_str(), step.as_str());
            let mut world = server();
            publish(&world, WEB, "1.0.2", 2);
            press(&mut world, Action::Update).unwrap();
            publish(&world, WEB, "1.0.3", 3);
            if *verb == Action::Start {
                press(&mut world, Action::Stop).unwrap();
            }
            let was = world.app("web");
            let up = world.ground.up.lock().unwrap().clone();
            let count = world.journal().len();
            forget(&world);
            breaks(&world, *step == Step::Back);
            world.ground.shut(*step);
            world.press(*verb, "web").unwrap();
            world.waits_at_the_gate();
            world.stop();
            world.ground.open();
            world.start();
            world.ends("web");

            let receipt = world.newest();
            assert_eq!(
                says(&receipt),
                (Kind::Click, "rolled_back", "interrupted"),
                "{what}"
            );
            assert_eq!(receipt.action, Some(*verb), "{what}");
            assert_eq!(world.journal().len(), count + 1, "{what}");
            let back = world.ground.brought_back.lock().unwrap().clone();
            assert_eq!(back.len(), 1, "{what}");
            // Before the switch there is only something to clean up.
            assert_eq!(back[0].1, *step != Step::Fetch, "{what}");
            assert_eq!(back[0].0.undo, [[11; 32], [1; 32]], "{what}");
            assert_eq!(*world.ground.up.lock().unwrap(), up, "{what}");
            let now = world.app("web");
            assert_eq!((now.stopped, &now.runs), (was.stopped, &was.runs), "{what}");
            assert_eq!(
                (now.undo_until, &now.before),
                (was.undo_until, &was.before),
                "{what}"
            );
            assert_eq!(now.approval, was.approval, "{what}");
        }
    }
}

/// It died after the receipt: the new version stays, and the state says all of it.
#[test]
fn a_crash_after_the_receipt_of_an_update() {
    for verb in [Action::Update, Action::Undo] {
        for state_was_written in [true, false] {
            let mut world = server();
            publish(&world, WEB, "1.0.2", 2);
            if verb == Action::Undo {
                press(&mut world, Action::Update).unwrap();
            }
            forget(&world);
            world.ground.shut(Step::Check);
            world.press(verb, "web").unwrap();
            world.waits_at_the_gate();
            let during = world.app("web");
            world.ground.shut_tidy.store(true, Ordering::SeqCst);
            world.ground.open();
            until("no state", || world.app("web").runs != during.runs);
            let after = world.app("web");
            assert!(after.open.is_some(), "busy until the old things are gone");
            let tidies = "tidy web 1".to_owned();
            until("no clean-up", || world.ground.asked().contains(&tidies));
            let journal = world.journal().len();
            world.stop();
            if !state_was_written {
                write(&world, &during);
            }
            world.ground.shut_tidy.store(false, Ordering::SeqCst);
            // The time to go back counts from the update, and not from the next start.
            later(&world, 500);
            world.start();
            world.ends("web");
            assert_eq!(world.journal().len(), journal);
            assert!(world.ground.brought_back.lock().unwrap().is_empty());
            assert_eq!(world.ground.tidied.lock().unwrap().len(), 1);
            let expected = AppState {
                open: None,
                ..after
            };
            // The id of an approval that is over may be forgotten.
            let now = AppState {
                used: expected.used.clone(),
                ..world.app("web")
            };
            assert_eq!(now, expected);
            let kept = world.ground.kept_for_undo.lock().unwrap()[0].len();
            assert_eq!(kept, if verb == Action::Update { 2 } else { 0 });
        }
    }
}

/// `stop` ended well, and the helper died before it could write it down: the receipt says it.
#[test]
fn a_crash_after_the_receipt_of_a_stop() {
    let mut world = server();
    world.ground.shut(Step::Start);
    world.press(Action::Stop, "web").unwrap();
    world.waits_at_the_gate();
    let during = world.app("web");
    world.ground.open();
    world.ends("web");
    world.stop();
    write(&world, &during);
    world.start();
    world.ends("web");
    assert!(world.app("web").stopped);
    assert!(world.ground.brought_back.lock().unwrap().is_empty());
}

/// The range has too few ports for a second version beside the first. Nothing is written down.
#[test]
fn an_update_without_a_free_port() {
    let mut world = server();
    let mut many = app();
    many.page = None;
    let ports = (8001..=8033).map(|port| InnerPort { port, udp: false });
    many.containers[1].ports = ports.collect();
    many.containers[1].health = Some(Health::Running);
    sign(&mut world, Change::Deploy(Box::new(many))).unwrap();
    world.ends("web");
    assert!(world.app("web").ports.len() >= 33);
    publish(&world, WEB, "1.0.2", 2);
    let mut rules = policy();
    rules.policy_version = 9;
    rules.app_ports_first = Some(20_000);
    rules.app_ports_last = Some(20_063);
    for environment in &mut rules.environments {
        *environment = Environment::new(&environment.name, Set::Normal);
    }
    world.write_policy(&rules);
    let was = world.app("web");
    let refused = world.report().clicks_refused;
    assert_eq!(world.press(Action::Update, "web"), Err("busy".to_owned()));
    assert_eq!(world.app("web"), was);
    assert_eq!(world.report().clicks_refused, refused + 1);
    let signed = sign(&mut world, Change::Update(Vec::new()));
    assert_eq!(signed, Err("no_port".to_owned()));
}
