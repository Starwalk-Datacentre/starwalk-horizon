#![cfg(test)]
//! Updates that apps take by themselves at night, through the real helper (contracts C2 9.5, C5 5 and C10 5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::thread::sleep;
use std::time::Duration;

use common::{World, lead, policy, says, until};
use starwalk_node_priv::plan::UNDO;
use starwalk_node_priv::server::Timing;
use sw_docs::v2::approval::{Approval, Ask, Change, Deploy};
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Click as Allowed, Environment, Policy, Set};
use sw_docs::v2::receipt::{Kind, Receipt};
use sw_docs::v2::report::Updates;
use sw_docs::v2::{Action, Step};
use sw_journal::journal::{TABLE, scan};
use sw_text::{Source, VersionLine};

const DAY: u64 = 86_400;
const HOUR: u64 = 3600;
/// From one look at the hour to the next.
const LOOKS: Duration = Duration::from_millis(20);

fn image(app: &str) -> String {
    format!("registry.example.com/{app}/web")
}

/// An app of one container on 1.0.1. New versions wait a day.
fn app(name: &str, updates: Updates) -> Deploy {
    let example =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/contracts/examples/intent-2");
    let approval = Approval::parse(&fs::read(example).unwrap()).unwrap();
    let Ask::App(_, Change::Deploy(mut deploy)) = approval.ask else {
        panic!("the example is a deploy");
    };
    deploy.updates = updates;
    deploy.wait_days = 1;
    let web = &mut deploy.containers[0];
    web.image = Source {
        registry: "registry.example.com".to_owned(),
        path: format!("{name}/web"),
    };
    web.line = Some(VersionLine::parse("1.*.*").unwrap());
    web.version = Some("1.0.1".to_owned());
    web.digest = Some([1; 32]);
    *deploy
}

fn rules() -> Policy {
    let mut rules = policy();
    for environment in &mut rules.environments {
        *environment = Environment::new(&environment.name, Set::Normal);
    }
    rules
}

fn sign(world: &mut World, name: &str, deploy: Deploy) -> Result<(), String> {
    let state = world.layout.state_dir.join("apps").join(name);
    let now = state.exists().then(|| world.app(name));
    let generation = now.as_ref().map_or(1, |now| now.generation + 1);
    let mut approval = world.changes(name, generation, Change::Deploy(Box::new(deploy)));
    if let Ask::App(of, _) = &mut approval.ask {
        of.base = now.and_then(|now| now.approval);
    }
    let parts = world.signed_by(&lead(), &approval)?;
    if parts.len() != 1 {
        return Err(world.receipt(&parts).code);
    }
    world.ends(name);
    Ok(())
}

/// A server at noon, with these apps.
fn server(apps: &[(&str, Updates)]) -> World {
    let mut world = World::enrolled();
    world.stop();
    world.write_policy(&rules());
    world.timing = Timing {
        looks: Duration::ZERO,
        night: LOOKS,
        ..Timing::default()
    };
    for (name, _) in apps {
        world.shelf.put(&image(name), "1.0.1", 1);
    }
    world.start();
    for (name, updates) in apps {
        sign(&mut world, name, app(name, *updates)).unwrap();
        assert_eq!(newest(&world).result, "applied");
    }
    world
}

/// This version of each app has waited long enough.
fn publish(world: &World, apps: &[&str], number: u8) {
    for name in apps {
        world
            .shelf
            .put(&image(name), &format!("1.0.{number}"), number);
    }
    look(world);
    later(world, DAY);
}

fn look(world: &World) {
    world
        .agent(Verb::Look, &Hcall::default(), Vec::new())
        .unwrap();
}

fn later(world: &World, seconds: u64) {
    world.system.now.fetch_add(seconds, Ordering::SeqCst);
}

fn clock(world: &World, hour: u32) {
    world.system.hour.store(hour, Ordering::SeqCst);
}

/// Long enough for the night to begin several times over.
fn a_while() {
    sleep(LOOKS * 15);
}

/// The first byte of what an app runs.
fn runs(world: &World, name: &str) -> u8 {
    world.app(name).runs[0].digest[0]
}

/// The receipts, from the file itself: asking the helper this often is more than it allows.
fn journal(world: &World) -> Vec<Receipt> {
    let file = fs::read(world.layout.state_dir.join("journal")).unwrap();
    // A receipt that is being written is not there yet.
    let found = scan(file.as_slice()).unwrap();
    let all = found.entries.iter().map(|entry| {
        let from = usize::try_from(entry.offset).unwrap();
        let record = &file[from..from + usize::try_from(entry.length).unwrap()];
        Receipt::parse(&sw_frame::parse(record, &TABLE).unwrap().parts[0]).unwrap()
    });
    all.collect()
}

fn newest(world: &World) -> Receipt {
    journal(world).pop().unwrap()
}

/// The receipts from this one on: the kind, the app and the result.
fn since(world: &World, count: usize) -> Vec<(Kind, String, String)> {
    let all = journal(world).into_iter().skip(count);
    all.map(|receipt| {
        let Target::App(app) = receipt.target else {
            panic!("a receipt without an app");
        };
        (receipt.kind, app, receipt.result)
    })
    .collect()
}

fn night(apps: &[(&str, &str)]) -> Vec<(Kind, String, String)> {
    let all = apps.iter();
    all.map(|(app, result)| (Kind::SelfDone, (*app).to_owned(), (*result).to_owned()))
        .collect()
}

fn breaks(world: &World, apps: &[&str]) {
    let mut broken = world.ground.broken_beside.lock().unwrap();
    *broken = apps.iter().map(|app| (*app).to_owned()).collect();
}

/// Between two and five, and only for the app that says so. The receipt names the approval in force and nobody.
#[test]
fn an_app_updates_itself_at_night() {
    let mut world = server(&[
        ("blog", Updates::Show),
        ("shop", Updates::SelfDone),
        ("wiki", Updates::Touch),
    ]);
    publish(&world, &["blog", "shop", "wiki"], 2);
    let was = world.app("shop");
    let count = journal(&world).len();
    for hour in [0, 1, 5, 6, 14, 23] {
        clock(&world, hour);
        a_while();
        assert_eq!(journal(&world).len(), count, "at {hour}");
    }
    clock(&world, 2);
    until("no update", || journal(&world).len() > count);
    world.ends("shop");
    let receipt = newest(&world);
    assert_eq!(says(&receipt), (Kind::SelfDone, "applied", "ok"));
    assert_eq!(receipt.target, Target::App("shop".to_owned()));
    assert_eq!(receipt.action, Some(Action::Update));
    assert_eq!((receipt.reference, receipt.by), (None, None));
    assert_eq!(receipt.generation, None);
    assert_eq!(
        (Some(receipt.digest), receipt.approval),
        (was.approval, was.approval)
    );
    assert_eq!(receipt.undo_until, Some(receipt.time + UNDO));
    let now = world.app("shop");
    assert_eq!((runs(&world, "shop"), &now.before), (2, &was.runs));
    assert_eq!((now.generation, now.clicked.len()), (was.generation, 0));
    // The two others wait for a person, and there is nothing more for this one.
    a_while();
    assert_eq!(journal(&world).len(), count + 1);
    assert_eq!((runs(&world, "blog"), runs(&world, "wiki")), (1, 1));

    // At four it can begin too.
    publish(&world, &["shop"], 3);
    clock(&world, 4);
    until("no update", || world.app("shop").runs[0].digest[0] == 3);
    // Someone can go back from it as from any other, and then it is not taken again.
    world.ends("shop");
    clock(&world, 12);
    world.press(Action::Undo, "shop").unwrap();
    world.ends("shop");
    clock(&world, 3);
    a_while();
    assert_eq!(runs(&world, "shop"), 2);
}

/// Never two at the same time, and the next begins only when nothing is left of the one before.
#[test]
fn one_app_after_the_other() {
    let apps = ["blog", "shop", "wiki"];
    let world = server(&apps.map(|app| (app, Updates::SelfDone)));
    publish(&world, &apps, 2);
    let count = journal(&world).len();
    world.ground.shut(Step::Check);
    clock(&world, 3);
    world.waits_at_the_gate();
    a_while();
    let open = |world: &World| {
        let all = apps.iter().filter(|app| world.app(app).open.is_some());
        all.copied().collect::<Vec<_>>()
    };
    assert_eq!(open(&world), ["blog"]);
    world.ground.shut_tidy.store(true, Ordering::SeqCst);
    world.ground.open();
    until("no receipt", || journal(&world).len() > count);
    a_while();
    assert_eq!(open(&world), ["blog"], "its old images are still there");
    world.ground.shut_tidy.store(false, Ordering::SeqCst);
    until("not all", || journal(&world).len() == count + 3);
    assert_eq!(
        since(&world, count),
        night(&[
            ("blog", "applied"),
            ("shop", "applied"),
            ("wiki", "applied")
        ])
    );
}

/// After the first that fails it is over for that night, also when the helper starts again. In the next night the
/// others have their turn before the one that failed.
#[test]
fn the_first_failure_ends_the_night() {
    let apps = ["blog", "shop", "wiki"];
    let mut world = server(&apps.map(|app| (app, Updates::SelfDone)));
    publish(&world, &apps, 2);
    let count = journal(&world).len();
    breaks(&world, &["shop"]);
    clock(&world, 2);
    until("no failure", || journal(&world).len() == count + 2);
    world.ends("shop");
    let first = [("blog", "applied"), ("shop", "rolled_back")];
    assert_eq!(since(&world, count), night(&first));
    let failed = newest(&world);
    assert_eq!(
        says(&failed),
        (Kind::SelfDone, "rolled_back", "health_failed")
    );
    assert_eq!(runs(&world, "shop"), 1);
    a_while();
    world.restart();
    look(&world);
    later(&world, 2 * HOUR);
    a_while();
    assert_eq!(since(&world, count), night(&first));
    // A person can still press.
    world.press(Action::Update, "wiki").unwrap();
    world.ends("wiki");
    assert_eq!(runs(&world, "wiki"), 2);

    // The next night, after a start in between: `wiki` is first, and `shop` the last.
    clock(&world, 12);
    publish(&world, &apps, 3);
    let count = journal(&world).len();
    world.restart();
    look(&world);
    clock(&world, 3);
    until("no failure", || journal(&world).len() == count + 3);
    world.ends("shop");
    let second = [
        ("wiki", "applied"),
        ("blog", "applied"),
        ("shop", "rolled_back"),
    ];
    assert_eq!(since(&world, count), night(&second));
}

/// An update that went well does not end the night, and neither does one that a person began and that failed. Both are
/// in the journal that the helper reads after a new start.
#[test]
fn a_new_start_in_a_good_night() {
    for by_a_person in [false, true] {
        let apps = ["blog", "shop"];
        let mut world = server(&apps.map(|app| (app, Updates::SelfDone)));
        publish(&world, &apps, 2);
        if by_a_person {
            breaks(&world, &["blog"]);
            world.press(Action::Update, "blog").unwrap();
        } else {
            world.ground.shut(Step::Check);
            clock(&world, 3);
            world.waits_at_the_gate();
            // So that `shop` does not follow at once.
            clock(&world, 12);
            a_while();
            world.ground.open();
        }
        world.ends("blog");
        assert_eq!(runs(&world, "blog"), if by_a_person { 1 } else { 2 });
        assert_eq!(runs(&world, "shop"), 1);
        world.restart();
        look(&world);
        clock(&world, 4);
        until("the night did not go on", || runs(&world, "shop") == 2);
        world.ends("shop");
    }
}

/// The same as above without a start in between, so that the helper has it in its memory only, over many days.
#[test]
fn an_app_that_always_fails_keeps_no_other_waiting() {
    let apps = ["blog", "shop"];
    let world = server(&apps.map(|app| (app, Updates::SelfDone)));
    breaks(&world, &["blog"]);
    for number in 2..5 {
        clock(&world, 12);
        publish(&world, &apps, number);
        let count = journal(&world).len();
        clock(&world, 3);
        until("no failure", || {
            let last = since(&world, count).pop();
            last.is_some_and(|(_, _, result)| result == "rolled_back")
        });
        world.ends("blog");
        a_while();
        let what = since(&world, count);
        let failed = ("blog", "rolled_back");
        match number {
            2 => assert_eq!(what, night(&[failed])),
            _ => assert_eq!(what, night(&[("shop", "applied"), failed])),
        }
    }
    assert_eq!((runs(&world, "blog"), runs(&world, "shop")), (1, 4));
}

/// The helper died in the middle: the old version comes back, the receipt says who had begun it, and the night is over.
#[test]
fn a_crash_at_night() {
    for step in [Step::Fetch, Step::Start, Step::Check] {
        let apps = ["blog", "shop"];
        let mut world = server(&apps.map(|app| (app, Updates::SelfDone)));
        publish(&world, &apps, 2);
        let count = journal(&world).len();
        world.ground.shut(step);
        clock(&world, 3);
        world.waits_at_the_gate();
        world.stop();
        world.ground.open();
        world.start();
        world.ends("blog");
        look(&world);
        a_while();
        assert_eq!(since(&world, count), night(&[("blog", "rolled_back")]));
        assert_eq!(newest(&world).code, "interrupted");
        assert_eq!((runs(&world, "blog"), runs(&world, "shop")), (1, 1));
    }
}

/// A lock does not come from Horizon, so it does not end the updates. What people and rules say does.
#[test]
fn what_ends_the_updates_of_the_night() {
    let begins = |world: &World| {
        clock(world, 3);
        a_while();
        world.ends("shop");
        runs(world, "shop") == 2
    };
    let ready = || {
        let world = server(&[("shop", Updates::SelfDone)]);
        publish(&world, &["shop"], 2);
        world
    };

    let world = ready();
    world.act(Action::Lock, Target::Server).unwrap();
    assert!(begins(&world), "a lock");

    let mut world = ready();
    world.press(Action::SelfOff, "shop").unwrap();
    assert!(!begins(&world), "somebody ended them");
    // A new approval begins them again.
    clock(&world, 12);
    sign(&mut world, "shop", app("shop", Updates::SelfDone)).unwrap();
    assert!(begins(&world), "a new approval");

    // Root takes the word from the clicks: the approval fits no more.
    let world = ready();
    let mut without = rules();
    without.policy_version += 1;
    for environment in &mut without.environments {
        environment.clicks.retain(|click| *click != Allowed::Update);
    }
    world.write_policy(&without);
    assert!(!begins(&world), "the rules");

    // With a clock that is not right nobody knows whether it is night.
    let mut world = ready();
    world.stop();
    world.system.synced.store(false, Ordering::SeqCst);
    world.start();
    assert!(!begins(&world), "the clock");

    // Without the filter nothing starts.
    let mut world = ready();
    world.stop();
    world.ground.no_filter.store(true, Ordering::SeqCst);
    world.start();
    look(&world);
    assert!(!begins(&world), "the filter");
}
