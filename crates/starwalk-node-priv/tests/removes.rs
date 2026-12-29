#![cfg(test)]
//! The end of an app through the real helper: with its data and without it, twice, and after a crash (contracts C2 3.1,
//! 5 and 6, C10 6.1 and 6.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{World, lead, policy, says, until, user};
use starwalk_node_priv::server::Timing;
use sw_docs::hcall::Direction;
use sw_docs::v2::approval::{Approval, Ask, Change, Deploy};
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Environment, Set};
use sw_docs::v2::receipt::Kind;
use sw_docs::v2::wire::Lines;
use sw_docs::v2::{Action, State, Step};
use sw_text::Source;

const WEB: &str = "registry.example.com/team/web";
const DELETE: Change = Change::Remove { delete: true };
const KEEP: Change = Change::Remove { delete: false };

/// An app of one container with a port.
fn app() -> Change {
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
    web.version = Some("1.0.1".to_owned());
    web.digest = Some([1; 32]);
    let deploy: Box<Deploy> = deploy;
    Change::Deploy(deploy)
}

/// A server on which the apps `web` and `shop` run, signed and deployed.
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
        logs: Duration::ZERO,
        ..Timing::default()
    };
    world.shelf.put(WEB, "1.0.1", 1);
    world.start();
    for name in ["web", "shop"] {
        change(&mut world, name, app());
        assert_eq!(world.newest().result, "applied");
    }
    world.ground.asked();
    world
}

fn has_data(world: &World, yes: bool) {
    let mut data = world.ground.data.lock().unwrap();
    data.clear();
    data.extend(yes.then(|| user("web")));
}

/// An approval that comes after everything that was signed for the app.
fn next(world: &mut World, name: &str, change: Change) -> Approval {
    let file = world.layout.state_dir.join("apps").join(name);
    let now = file.exists().then(|| world.app(name));
    let generation = now.as_ref().map_or(1, |now| now.generation + 1);
    let mut approval = world.changes(name, generation, change);
    if let Ask::App(of, _) = &mut approval.ask {
        of.base = now
            .filter(|now| now.removed.is_none())
            .and_then(|now| now.approval);
    }
    approval
}

fn send(world: &World, approval: &Approval) -> Result<(), String> {
    let parts = world.signed_by(&lead(), approval)?;
    match parts.len() {
        1 => Ok(()),
        _ => Err(world.receipt(&parts).code),
    }
}

/// Has a change signed and carried out.
fn change(world: &mut World, name: &str, change: Change) -> Approval {
    let approval = next(world, name, change);
    assert_eq!(send(world, &approval), Ok(()));
    world.ends(name);
    approval
}

fn write(world: &World, app: &AppState) {
    let file = world.layout.state_dir.join("apps").join(&app.app);
    fs::write(file, app.to_bytes().unwrap()).unwrap();
}

/// The approvals that the server keeps, by their file, with what is in them. One may go while this looks.
fn texts(world: &World) -> Vec<(PathBuf, Vec<u8>)> {
    let folder = fs::read_dir(world.layout.state_dir.join("approvals")).unwrap();
    let files = folder.flatten().map(|entry| entry.path());
    files
        .filter_map(|file| Some((file.clone(), fs::read(file).ok()?)))
        .collect()
}

/// Nothing of the app is in force, and it takes nothing on the server.
fn assert_removed(world: &World, kept: bool, what: &str) {
    let app = world.app("web");
    assert!(app.removed.is_some(), "{what}");
    assert_eq!(app.data_kept, kept, "{what}");
    assert_eq!(app.approval, None, "{what}");
    assert!(app.ports.is_empty() && app.runs.is_empty(), "{what}");
    assert!(app.before.is_empty() && app.not_again.is_empty(), "{what}");
    assert_eq!((app.undo_until, app.stopped), (None, false), "{what}");
    assert_eq!(world.ground.see("web.web").map(|now| now.state), None);
    // Its settings are in the approval, which goes right after the state is written. That of `shop` stays.
    until(what, || texts(world).len() == 1);
    assert!(world.ground.is_up("shop.web"), "{what}");
}

/// The receipt says what is left: nothing. The port is free for the next app, and the other app never noticed.
#[test]
fn a_signed_removal_ends_an_app() {
    let mut world = server();
    let was = world.app("web");
    let shop = world.app("shop");
    let removal = change(&mut world, "web", DELETE);
    assert_eq!(world.ground.asked(), ["remove web delete=true"]);
    let receipt = world.newest();
    assert_eq!(says(&receipt), (Kind::Intent, "applied", "ok"));
    assert_eq!(receipt.action, Some(Action::Remove));
    assert_eq!(receipt.generation, Some(was.generation + 1));
    assert_eq!((receipt.approval, receipt.undo_until), (None, None));
    assert!(receipt.images.is_empty());
    assert_removed(&world, false, "deleted");
    assert_eq!(world.app("shop"), shop);
    assert!(world.press(Action::Start, "web").is_err());

    // The state of a removed app is still there after a start, and what was signed before does not count any more.
    world.restart();
    assert_removed(&world, false, "after a start");
    assert!(send(&world, &removal).is_err());

    let mut other = next(&mut world, "wiki", app());
    if let Ask::App(_, Change::Deploy(deploy)) = &mut other.ask {
        assert_eq!(deploy.containers[0].ports.len(), was.ports.len());
    }
    assert_eq!(send(&world, &other), Ok(()));
    world.ends("wiki");
    assert_eq!(world.app("wiki").ports[0].host, was.ports[0].host);
}

/// An approval that was held back does not bring the app back. A new one does, and it begins like a new app.
#[test]
fn an_old_approval_does_not_bring_it_back() {
    let mut world = server();
    let mut held_back = next(&mut world, "web", app());
    change(&mut world, "web", DELETE);
    assert_eq!(send(&world, &held_back), Err("old_generation".to_owned()));
    if let Ask::App(of, _) = &mut held_back.ask {
        of.base = None;
    }
    assert_eq!(send(&world, &held_back), Err("old_generation".to_owned()));
    assert_removed(&world, false, "refused");

    change(&mut world, "web", app());
    let app = world.app("web");
    assert_eq!((app.removed, app.generation), (None, 3));
    assert!(app.before.is_empty() && app.undo_until.is_none());
    assert!(world.ground.is_up("web.web"));
}

/// C6 6: for a day the report names the app with its environment and its generation, and a new one goes on from there.
#[test]
fn a_removed_app_is_reported_for_a_day() {
    let mut world = server();
    assert!(world.report().removed.is_empty());
    change(&mut world, "web", DELETE);
    let was = world.app("web");
    let report = world.report();
    assert!(report.apps.iter().all(|app| app.name != "web"));
    let [gone] = &report.removed[..] else {
        panic!("{:?}", report.removed);
    };
    assert_eq!(
        (gone.app.as_str(), &gone.environment),
        ("web", &was.environment)
    );
    assert_eq!(
        (gone.generation, Some(gone.time)),
        (was.generation, was.removed)
    );

    let removed = was.removed.unwrap();
    let at = |now: u64| {
        world.system.now.store(now, Ordering::SeqCst);
        world.report().removed.len()
    };
    assert_eq!((at(removed + 86_459), at(removed + 86_460)), (1, 0));
    at(removed + 60);

    change(&mut world, "web", app());
    let report = world.report();
    assert!(report.removed.is_empty());
    assert!(report.apps.iter().any(|app| app.name == "web"));
}

/// C6 6: while its data is there the server knows a removed app for longer than a day, and so does the report.
#[test]
fn a_removed_app_is_reported_while_its_data_stays() {
    let mut world = server();
    has_data(&world, true);
    change(&mut world, "web", KEEP);
    let was = world.app("web");
    let week = was.removed.unwrap() + 7 * 86_400;
    world.system.now.store(week, Ordering::SeqCst);
    let gone = world.report().removed;
    assert_eq!(gone.len(), 1);
    assert_eq!(
        (gone[0].generation, Some(gone[0].time)),
        (was.generation, was.removed)
    );
    // It comes back under its name, and its data with it.
    change(&mut world, "web", app());
    assert!(world.report().removed.is_empty());
    assert!(world.ground.is_up("web.web"));
}

/// With `keep` the state says that data is there, until a `delete` takes that too.
#[test]
fn data_stays_until_it_is_deleted() {
    let mut world = server();
    has_data(&world, true);
    change(&mut world, "web", KEEP);
    assert_eq!(world.ground.asked(), ["remove web delete=false"]);
    assert_removed(&world, true, "kept");
    let again = next(&mut world, "web", KEEP);
    assert_eq!(send(&world, &again), Err("nothing_to_do".to_owned()));
    change(&mut world, "web", DELETE);
    assert_removed(&world, false, "deleted");

    // One that has no data has nothing to keep.
    change(&mut world, "web", app());
    change(&mut world, "web", KEEP);
    assert_removed(&world, false, "nothing to keep");
}

/// When a removal fails, the app is not called removed, and the next approval finishes it.
#[test]
fn a_removal_that_fails_is_said() {
    let mut world = server();
    let was = world.app("web");
    world.ground.lost.lock().unwrap().insert("web".to_owned());
    change(&mut world, "web", DELETE);
    assert_eq!(says(&world.newest()), (Kind::Intent, "failed", "internal"));
    let now = world.app("web");
    assert_eq!((now.removed, now.approval), (None, was.approval));
    assert_eq!(now.ports, was.ports);
    world.ground.lost.lock().unwrap().clear();
    change(&mut world, "web", DELETE);
    assert_removed(&world, false, "the second one");

    // A `delete` of kept data that fails: it is as removed as before.
    change(&mut world, "web", app());
    has_data(&world, true);
    change(&mut world, "web", KEEP);
    let removed = world.app("web").removed;
    world.system.now.fetch_add(50, Ordering::SeqCst);
    world.ground.lost.lock().unwrap().insert("web".to_owned());
    change(&mut world, "web", DELETE);
    assert_eq!(world.newest().result, "failed");
    assert_removed(&world, true, "still kept");
    assert_eq!(world.app("web").removed, removed);
}

/// The helper dies while it removes an app. The receipt says so, and a new approval finishes it (C10 6.4 rule 3).
#[test]
fn a_crash_in_a_removal() {
    for kept_before in [false, true] {
        let what = format!("kept before: {kept_before}");
        let mut world = server();
        has_data(&world, true);
        if kept_before {
            change(&mut world, "web", KEEP);
        }
        let was = world.app("web");
        let count = world.journal().len();
        world.ground.shut(Step::Start);
        let removal = next(&mut world, "web", DELETE);
        assert_eq!(send(&world, &removal), Ok(()));
        world.waits_at_the_gate();
        world.stop();
        world.ground.open();
        world.start();
        world.ends("web");
        assert_eq!(world.journal().len(), count + 1, "{what}");
        let receipt = world.newest();
        assert_eq!(
            says(&receipt),
            (Kind::Intent, "failed", "interrupted"),
            "{what}"
        );
        // Nothing is taken back: nobody knows how far it came.
        assert!(world.ground.brought_back.lock().unwrap().is_empty());
        if kept_before {
            assert_removed(&world, true, &what);
        } else {
            assert_eq!(world.app("web").approval, was.approval, "{what}");
            assert_eq!(world.app("web").removed, None, "{what}");
        }
        change(&mut world, "web", DELETE);
        assert_eq!(world.newest().result, "applied", "{what}");
        assert_removed(&world, false, &what);
    }
}

/// It died after the receipt: the app is removed, there is no second receipt, and the state says all of it.
#[test]
fn a_crash_after_the_receipt_of_a_removal() {
    for kept in [false, true] {
        let what = format!("kept: {kept}");
        let mut world = server();
        has_data(&world, kept);
        world.ground.shut(Step::Start);
        let removal = next(&mut world, "web", KEEP);
        assert_eq!(send(&world, &removal), Ok(()));
        world.waits_at_the_gate();
        let during = world.app("web");
        let approvals = texts(&world);
        world.ground.open();
        world.ends("web");
        let after = world.app("web");
        let count = world.journal().len();
        world.stop();
        // The state is written before the text of its approval goes.
        write(&world, &during);
        for (file, text) in approvals {
            fs::write(file, text).unwrap();
        }
        world.system.now.fetch_add(500, Ordering::SeqCst);
        world.start();
        world.ends("web");
        assert_eq!(world.journal().len(), count, "{what}");
        assert_removed(&world, kept, &what);
        // The time is that of the receipt, not of the start.
        assert_eq!(world.app("web"), after, "{what}");
    }
}

/// An app that 0.1.0 started ends in the same way, without a deploy of today before it.
#[test]
fn an_app_of_010_is_removed() {
    let mut world = World::updated();
    let mut approval = next(&mut world, "blog", DELETE);
    if let Ask::App(of, _) = &mut approval.ask {
        of.base = None;
    }
    assert_eq!(send(&world, &approval), Ok(()));
    world.ends("blog");
    assert_eq!(says(&world.newest()), (Kind::Intent, "applied", "ok"));
    assert_eq!(world.ground.asked(), ["remove blog delete=true"]);
    let app = world.app("blog");
    assert!(app.removed.is_some() && app.ports.is_empty());
    assert!(!world.ground.is_up("blog") && world.ground.is_up("shop"));
}

/// The helper dies while an app comes back to its kept data. The data is still there, so the state goes on to say it.
#[test]
fn a_crash_in_a_deploy_over_kept_data() {
    let mut world = server();
    has_data(&world, true);
    change(&mut world, "web", KEEP);
    world.ground.shut(Step::Start);
    let approval = next(&mut world, "web", app());
    assert_eq!(send(&world, &approval), Ok(()));
    world.waits_at_the_gate();
    world.stop();
    world.ground.open();
    world.start();
    world.ends("web");
    assert_eq!(world.newest().result, "failed");
    assert_removed(&world, true, "a deploy that was cut off");
    change(&mut world, "web", app());
    let now = world.app("web");
    assert_eq!((now.removed, now.data_kept), (None, false));

    // An app that never ran has no data, and nobody removed it.
    let mut broken = world.ground.broken_beside.lock().unwrap();
    broken.insert("wiki".to_owned());
    drop(broken);
    change(&mut world, "wiki", app());
    let now = world.app("wiki");
    assert_eq!((now.removed, now.data_kept), (None, false));
    // The report has it, without an approval and without containers. Added again, it goes on from that generation.
    let reported = world.reported("wiki");
    assert_eq!((reported.approval, reported.form), (None, 2));
    assert_eq!(reported.generation, now.generation);
    assert_eq!(reported.state, State::Failed);
    assert!(reported.containers.is_empty());
    world.ground.broken_beside.lock().unwrap().clear();
    change(&mut world, "wiki", app());
    let reported = world.reported("wiki");
    assert!(reported.approval.is_some() && !reported.containers.is_empty());
}

/// The lines of a try that failed, by the names in the files: the container may be one that the app does not have, and
/// the app may be gone again.
#[test]
fn the_lines_of_a_failed_try_can_be_read() {
    let mut world = server();
    *world.ground.homes.lock().unwrap() = world.base.join("homes");
    let logs = world.base.join("homes").join(user("web")).join("logs");
    fs::create_dir_all(&logs).unwrap();
    let line = "2026-12-26T03:15:01.123456789Z stdout F no database\n";
    let read = |world: &World, container: Option<&str>, failed: bool| {
        let call = Hcall {
            id: Some("3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned()),
            target: Target::App("web".to_owned()),
            container: container.map(str::to_owned),
            lines: Lines {
                failed,
                ..Lines::default()
            },
            ..Hcall::default()
        };
        assert!(call.to_bytes(Verb::Logs, Direction::Request).is_ok());
        let parts = world.agent(Verb::Logs, &call, Vec::new())?;
        Ok::<String, String>(String::from_utf8(parts[3].clone()).unwrap())
    };
    let missing = Err("not_found".to_owned());
    // None failed. That is no fault.
    assert_eq!(read(&world, None, true), Ok("\n".to_owned()));
    fs::write(logs.join("new.failed"), line).unwrap();
    let said = Ok("1798254901.123 new no database\n".to_owned());
    assert_eq!(read(&world, None, true), said);
    assert_eq!(read(&world, Some("new"), true), said);
    // One of a container that the app has is there once.
    fs::write(logs.join("web.failed"), line).unwrap();
    let web = "1798254901.123 web no database\n";
    assert_eq!(read(&world, Some("web"), true), Ok(web.to_owned()));
    fs::remove_file(logs.join("web.failed")).unwrap();
    // It is no container of the app, and its lines are none of the app's.
    assert_eq!(read(&world, Some("new"), false), missing);
    assert_eq!(read(&world, Some("other"), true), missing);
    assert_eq!(read(&world, None, false), Ok("\n".to_owned()));

    // Removed, and a new first try failed.
    change(&mut world, "web", DELETE);
    assert!(world.app("web").removed.is_some());
    assert_eq!(read(&world, None, true), said);
    assert_eq!(read(&world, None, false), missing);
    fs::remove_file(logs.join("new.failed")).unwrap();
    assert_eq!(read(&world, None, true), missing);
}
