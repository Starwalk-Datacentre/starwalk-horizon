#![cfg(test)]
//! A signed `deploy` through the real helper (contracts C2 3.1, C2 5 and C10 5 and 6.4): the ports, the state, the
//! receipt, and what is so after a crash at any moment. How a version starts beside the old one is in `deploy.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::sync_channel;
use std::time::{Duration, Instant};

use common::{APPS, START, World, lead, policy, says, until, user};
use starwalk_node_priv::deploy::Before;
use starwalk_node_priv::load::Reading;
use starwalk_node_priv::plan::{Approved, Around, No, plan};
use starwalk_node_priv::writer::{ACTION_LIMIT, Parts, Writer};
use sw_docs::v2::approval::{Approval, Ask, Change, Container, Deploy, Health};
use sw_docs::v2::appstate::AppState;
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Environment, Set};
use sw_docs::v2::receipt::Kind;
use sw_docs::v2::{Action, State, Step};
use sw_policy::Code;
use sw_sig::sha256;
use sw_text::{InnerPort, Source, VersionLine};

/// An app of one container, `web`, with one port and this content.
fn one(content: u8) -> Deploy {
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
    web.version = Some(format!("1.0.{content}"));
    web.digest = Some([content; 32]);
    *deploy
}

/// The same with the port inside that the apps of 0.1.0 have.
fn at_8080(mut deploy: Deploy) -> Deploy {
    deploy.page = None;
    deploy.containers.last_mut().unwrap().ports = vec![InnerPort {
        port: 8080,
        udp: false,
    }];
    deploy
}

/// A server with the three apps of 0.1.0, whose rules allow what a new server allows.
fn server() -> World {
    let mut world = World::of_0_1_0();
    let mut rules = policy();
    for environment in &mut rules.environments {
        let clicks = environment.clicks.clone();
        *environment = Environment::new(&environment.name, Set::Normal);
        environment.clicks = clicks;
    }
    world.write_policy(&rules);
    world.start();
    world.ground.asked();
    world
}

fn beside(name: &str, content: u8) -> Container {
    let mut container = one(content).containers.remove(0);
    container.name = name.to_owned();
    container.ports.clear();
    container.image.path = format!("team/{name}");
    container
}

/// The same with a database beside it.
fn two(content: u8) -> Deploy {
    let mut deploy = one(content);
    deploy.containers.insert(0, beside("db", content));
    deploy
}

fn digest_of(approval: &Approval) -> [u8; 32] {
    sha256(&approval.to_bytes().unwrap()).unwrap()
}

/// Has a deploy signed and sent, and says what came back.
fn send(world: &mut World, app: &str, deploy: Deploy) -> (Approval, Result<(), String>) {
    let state = world.layout.state_dir.join("apps").join(app);
    let now = state.exists().then(|| world.app(app));
    let generation = now.as_ref().map_or(1, |now| now.generation + 1);
    let mut approval = world.changes(app, generation, Change::Deploy(Box::new(deploy)));
    if let Ask::App(of, _) = &mut approval.ask {
        // A removed app has none in force (C2 5 step 8).
        of.base = now
            .filter(|now| now.removed.is_none())
            .and_then(|now| now.approval);
    }
    let parts = world.signed_by(&lead(), &approval);
    let code = parts.and_then(|parts| match parts.len() {
        1 => Ok(()),
        _ => Err(world.receipt(&parts).code),
    });
    (approval, code)
}

/// The same, until it has ended.
fn deploy(world: &mut World, app: &str, deploy: Deploy) -> Approval {
    let (approval, code) = send(world, app, deploy);
    assert_eq!(code, Ok(()));
    world.ends(app);
    approval
}

fn kept(world: &World) -> BTreeSet<String> {
    let folder = fs::read_dir(world.layout.state_dir.join("approvals"));
    let names = folder.into_iter().flatten().flatten();
    names
        .map(|entry| entry.file_name().into_string().unwrap())
        .collect()
}

/// The files of approvals that are not needed go right after the state is written.
fn keeps(world: &World, needed: &BTreeSet<String>, what: &str) {
    until(
        &format!("{what}: {:?}, not {needed:?}", kept(world)),
        || kept(world) == *needed,
    );
}

fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn hosts(app: &AppState) -> Vec<(String, String, u16)> {
    let ports = app.ports.iter();
    ports
        .map(|port| (port.container.clone(), port.inner.to_string(), port.host))
        .collect()
}

fn write(world: &World, app: &AppState) {
    let file = world.layout.state_dir.join("apps").join(&app.app);
    fs::write(file, app.to_bytes().unwrap()).unwrap();
}

/// A new app: its state, its receipt, its report, and what root is told.
#[test]
fn a_signed_deploy_makes_an_app() {
    let mut world = server();
    world.ground.shut(Step::Check);
    let (approval, code) = send(&mut world, "web", two(7));
    assert_eq!(code, Ok(()));
    world.waits_at_the_gate();
    // While it runs, the state says so and the old things are all there is. The text of the approval is kept already.
    let digest = digest_of(&approval);
    let during = world.app("web");
    let open = during.open.clone().unwrap();
    assert_eq!(
        (open.action, open.step, open.digest),
        (Action::Deploy, Step::Check, digest)
    );
    assert_eq!((during.approval, during.runs.len()), (None, 0));
    assert_eq!(kept(&world), BTreeSet::from([hex(&digest)]));
    // Horizon sends it again when it hears nothing, and nothing begins again.
    let again = world.signed_by(&lead(), &approval).unwrap();
    assert_eq!(world.receipt(&again).code, "replayed");
    world.ground.open();
    world.ends("web");

    let app = world.app("web");
    assert_eq!((app.form, app.approval), (2, Some(digest)));
    assert_eq!((app.user.as_str(), app.generation), (&*user("web"), 1));
    let runs: Vec<_> = app
        .runs
        .iter()
        .map(|runs| (runs.container.as_str(), runs.digest, runs.tag.as_deref()))
        .collect();
    assert_eq!(
        runs,
        [
            ("db", [7; 32], Some("1.0.7")),
            ("web", [7; 32], Some("1.0.7"))
        ]
    );
    // The lowest free one: the apps of before have the first three.
    assert_eq!(hosts(&app), [("web".to_owned(), "80".to_owned(), 20_003)]);

    let receipt = world.newest();
    assert_eq!(says(&receipt), (Kind::Intent, "applied", "ok"));
    assert_eq!((receipt.approval, receipt.digest), (Some(digest), digest));
    assert_eq!(receipt.images, app.runs);
    assert_eq!(receipt.container, None);
    assert_eq!(receipt.generation, Some(1));

    let changes = world.ground.changes.lock().unwrap().clone();
    let [change] = &changes[..] else {
        panic!("one change");
    };
    assert_eq!(change.new.ports, app.ports);
    assert!(matches!(change.held.before, Before::Nothing));
    let check: Vec<u16> = change.check_ports.iter().map(|port| port.host).collect();
    assert!(check.iter().all(|port| *port > 20_003), "{check:?}");
    // The old things go when all of that is written down.
    assert_eq!(world.ground.tidied.lock().unwrap().len(), 1);

    let reported = world.reported("web");
    assert_eq!(
        (reported.state, reported.containers.len()),
        (State::Running, 2)
    );
    assert_eq!(reported.ports, app.ports);
    assert_eq!(reported.approval, Some(digest));
}

/// The load of each container stands with that container.
#[test]
fn every_container_is_in_the_report() {
    let mut world = server();
    deploy(&mut world, "web", two(1));
    let set = |unit: &str, memory| {
        let reading = Reading {
            group: unit.to_owned(),
            cpu_usec: 0,
            memory,
            at: Instant::now(),
        };
        let mut loads = world.ground.loads.lock().unwrap();
        loads.insert(unit.to_owned(), reading);
    };
    set("web.db", 100 << 20);
    set("web.web", 30 << 20);
    let memory = |world: &World| -> Vec<(String, u32)> {
        let containers = world.reported("web").containers.into_iter();
        containers.map(|one| (one.name, one.memory_mb)).collect()
    };
    let all = [("db".to_owned(), 100), ("web".to_owned(), 30)];
    assert_eq!(memory(&world), all);
    // One of two is down: the app is as its worst container is, and the other one still says how it is.
    world.ground.set("web.db", false);
    let state = |world: &World| {
        let app = world.reported("web");
        let each: Vec<State> = app.containers.iter().map(|one| one.state).collect();
        (app.state, each)
    };
    // A helper that starts looks at every app before it answers.
    world.restart();
    let (whole, each) = state(&world);
    assert_eq!((whole, each[1]), (each[0], State::Running));
}

/// C2 3.1 step 1 and C10 6.1: a port is the app's for its whole life.
#[test]
fn an_app_keeps_its_ports() {
    let mut world = server();
    let port = |port: u16| InnerPort { port, udp: false };
    let with = |ports: &[u16], content| {
        let mut deploy = one(content);
        deploy.page = None;
        deploy.containers[0].ports = ports.iter().map(|p| port(*p)).collect();
        deploy
    };
    deploy(&mut world, "web", with(&[80, 81], 1));
    let first = hosts(&world.app("web"));
    assert_eq!(
        first.iter().map(|p| p.2).collect::<Vec<_>>(),
        [20_003, 20_004]
    );
    // One goes back within one approval, so that ends with the next one.
    world.stop();
    let mut app = world.app("web");
    app.undo_until = Some(START + 1000);
    app.before.clone_from(&app.runs);
    write(&world, &app);
    world.start();
    // Another app takes the next one.
    let mut other = with(&[80], 1);
    other.containers[0].ports = vec![port(80)];
    deploy(&mut world, "api", other);
    assert_eq!(hosts(&world.app("api"))[0].2, 20_005);
    // A port that the new version does not name stays the app's, and leads nowhere.
    deploy(&mut world, "web", with(&[81], 2));
    let web = world.app("web");
    assert_eq!(hosts(&web), first);
    assert_eq!((web.undo_until, web.before.len()), (None, 0));
    let reported = world.reported("web").ports;
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].host, 20_004);
    let change = world
        .ground
        .changes
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert_eq!(change.new.ports, reported);
    let call = Hcall {
        target: Target::App("web".to_owned()),
        ..Hcall::default()
    };
    let parts = world.root(Verb::Export, &call, Vec::new()).unwrap();
    let compose = String::from_utf8(parts[1].clone()).unwrap();
    assert!(
        compose.contains("20004") && !compose.contains("20003"),
        "{compose}"
    );
    // It comes back with the same number, and a new one is the lowest that nobody has.
    deploy(&mut world, "web", with(&[80, 81, 90], 3));
    let now: Vec<u16> = hosts(&world.app("web")).iter().map(|p| p.2).collect();
    assert_eq!(now, [20_003, 20_004, 20_006]);
}

/// An app whose file is damaged still has its ports, which only its unit says (C10 6.4). Nobody else gets them.
#[test]
fn the_ports_of_a_damaged_app_are_not_free() {
    let mut world = server();
    world.stop();
    let file = world.layout.state_dir.join("apps").join(APPS[0]);
    fs::write(file, "damaged").unwrap();
    world.start();
    deploy(&mut world, "web", one(1));
    assert_eq!(hosts(&world.app("web"))[0].2, 20_003);
    // While a file is damaged nobody knows which approval it needs, so none is removed.
    deploy(&mut world, "web", one(2));
    // The writer has done all of it when it answers again.
    world.report();
    assert_eq!(kept(&world).len(), 2);
    drop(world);

    // The same for an app of today with several units, and not for one whose name only begins like it.
    let mut world = server();
    let port = |port| InnerPort { port, udp: false };
    let mut both = two(1);
    both.containers[0].ports = vec![port(5432)];
    deploy(&mut world, "web", both);
    world.stop();
    let units = world.base.join("units");
    for (name, host) in [
        ("starwalk-web.db.service", 20_003),
        ("starwalk-web.web.service", 20_004),
        ("starwalk-web-2.web.service", 20_005),
        ("starwalk-web.old.txt", 20_006),
    ] {
        let line = format!("ExecStart=/usr/bin/podman run --publish=127.0.0.1:{host}:80 x\n");
        fs::write(units.join(name), line).unwrap();
    }
    fs::write(world.layout.state_dir.join("apps/web"), "damaged").unwrap();
    world.start();
    deploy(&mut world, "api", one(1));
    assert_eq!(hosts(&world.app("api"))[0].2, 20_005);
}

/// What is asked with too few ports, or without a content to start.
#[test]
fn what_the_server_cannot_give_is_refused() {
    let mut rules = policy();
    rules.app_ports_first = Some(20_000);
    rules.app_ports_last = Some(20_063);
    let user = user("web");
    let ask = |deploy: Deploy, app: Option<&AppState>, taken: BTreeSet<u16>| {
        let new = Approved {
            generation: 9,
            deploy,
        };
        let around = Around {
            policy: &rules,
            taken,
            seed: 5,
            now: START,
            first_seen: &|_, _| Some(START - 100),
        };
        let before = app.map(|_| Approved {
            generation: 1,
            deploy: one(1),
        });
        plan(("web", &user), app, before.as_ref(), &new, &around)
    };
    let all = 20_000..=20_063;
    let no_port = No::Refused(Code::NoPort);
    assert_eq!(
        ask(one(1), None, all.clone().collect()).unwrap_err(),
        no_port
    );
    // One free port is enough for the app and not for its first check.
    let but_one = all.clone().skip(1).collect();
    assert_eq!(ask(one(1), None, but_one).unwrap_err(), no_port);
    let but_two: BTreeSet<u16> = all.skip(2).collect();
    let planned = ask(one(1), None, but_two).unwrap();
    assert_eq!(planned.ports[0].host, 20_000);
    assert_eq!(planned.change.check_ports[0].host, 20_001);
    assert_eq!(planned.runs[0].seen, START - 100);

    // A line without a content: what runs now stays, when it comes from the same place.
    let mut open = one(1);
    open.containers[0].digest = None;
    open.containers[0].version = None;
    let nothing = No::Refused(Code::NothingReady);
    let free = BTreeSet::new;
    assert_eq!(ask(open.clone(), None, free()).unwrap_err(), nothing);
    let mut world = server();
    deploy(&mut world, "web", one(4));
    let app = world.app("web");
    let planned = ask(open.clone(), Some(&app), free()).unwrap();
    assert_eq!(planned.runs, app.runs);
    open.containers[0].image.path = "team/other".to_owned();
    assert_eq!(ask(open, Some(&app), free()).unwrap_err(), nothing);
}

/// A refusal of the server writes nothing down but the receipt, and the id is not used: the same approval can come
/// again when there is something to start.
#[test]
fn a_refused_deploy_leaves_nothing() {
    let mut world = server();
    let mut later = one(1);
    later.containers[0].digest = None;
    later.containers[0].version = None;
    let (_, code) = send(&mut world, "web", later);
    assert_eq!(code, Err("nothing_ready".to_owned()));
    // Something that this version cannot do yet.
    let mut lent = one(1);
    lent.containers[0].from_docker = Some([9; 32]);
    let (_, code) = send(&mut world, "web", lent);
    assert_eq!(code, Err("bad_version".to_owned()));
    assert!(!world.layout.state_dir.join("apps/web").exists());
    assert!(kept(&world).is_empty());
    assert!(world.ground.changes.lock().unwrap().is_empty());
}

/// C2 3.1: whatever goes wrong, the approval in force is the one before, and its version runs.
#[test]
fn failed_deploy_keeps_the_old_approval() {
    let mut world = server();
    let first = deploy(&mut world, "web", two(1));
    let before = world.app("web");
    for (content, beside) in [(2, true), (3, false)] {
        let broken = if beside {
            &world.ground.broken_beside
        } else {
            &world.ground.broken
        };
        broken.lock().unwrap().insert("web".to_owned());
        let failed = deploy(&mut world, "web", two(content));
        for all in [&world.ground.broken_beside, &world.ground.broken] {
            all.lock().unwrap().clear();
        }
        let code = if beside {
            "health_failed"
        } else {
            "start_failed"
        };
        let receipt = world.newest();
        assert_eq!(says(&receipt), (Kind::Intent, "rolled_back", code));
        assert_eq!(receipt.container.as_deref(), Some("db"));
        assert_eq!(receipt.digest, digest_of(&failed));
        // What is so after it: the version before, with its approval.
        assert_eq!(receipt.approval, Some(digest_of(&first)));
        assert_eq!(receipt.images, before.runs);

        let app = world.app("web");
        assert_eq!((app.approval, &app.runs), (before.approval, &before.runs));
        assert_eq!(app.ports, before.ports);
        assert!(world.ground.is_up("web.web") && world.ground.is_up("web.db"));
        keeps(&world, &BTreeSet::from([hex(&digest_of(&first))]), code);
        // No click takes a version that failed here (C2 3.8).
        assert!(
            app.not_again
                .iter()
                .any(|v| (v.container.as_str(), v.digest) == ("db", [content; 32]))
        );
        assert_eq!(world.reported("web").approval, Some(digest_of(&first)));
    }
    // Content that ran before did not fail: something else in the approval did.
    world.ground.broken.lock().unwrap().insert("web".to_owned());
    deploy(&mut world, "web", two(1));
    world.ground.broken.lock().unwrap().clear();
    let app = world.app("web");
    assert!(app.not_again.iter().all(|v| v.digest != [1; 32]));
    // The one that people sign again does run, and is not held against them any more.
    deploy(&mut world, "web", two(3));
    let app = world.app("web");
    assert_eq!(app.runs[0].digest, [3; 32]);
    // And it is higher than the other one that failed, so that is forgotten too (C10 6.1).
    assert!(app.not_again.is_empty());

    // The first version of an app: there is nothing to go back to.
    world
        .ground
        .broken_beside
        .lock()
        .unwrap()
        .insert("new".to_owned());
    deploy(&mut world, "new", one(1));
    let receipt = world.newest();
    assert_eq!(says(&receipt), (Kind::Intent, "failed", "health_failed"));
    assert_eq!((receipt.approval, receipt.images.len()), (None, 0));
    assert!(world.app("new").runs.is_empty());
}

/// C10 6.4. The helper dies in each step, and after each start the app is as it was, with a receipt that says so.
#[test]
fn crash_in_each_step_brings_the_app_back() {
    for before in ["nothing", "0.1.0", "version"] {
        for step in [Step::Fetch, Step::Start, Step::Check, Step::Back] {
            let what = format!("{before}, {}", step.as_str());
            let mut world = server();
            let app = if before == "0.1.0" { "shop" } else { "web" };
            if before == "version" {
                deploy(&mut world, app, two(1));
            }
            let was = (before != "nothing").then(|| world.app(app));
            let up = world.ground.up.lock().unwrap().clone();
            if step == Step::Back {
                world.ground.broken.lock().unwrap().insert(app.to_owned());
            }
            world.ground.shut(step);
            let (approval, code) = send(&mut world, app, two(2));
            assert_eq!(code, Ok(()), "{what}");
            world.waits_at_the_gate();
            let count = world.journal().len();
            world.stop();
            world.ground.open();
            world.start();
            world.ends(app);

            let receipt = world.newest();
            let result = if was.is_some() {
                "rolled_back"
            } else {
                "failed"
            };
            assert_eq!(
                says(&receipt),
                (Kind::Intent, result, "interrupted"),
                "{what}"
            );
            assert_eq!(receipt.digest, digest_of(&approval), "{what}");
            assert_eq!(world.journal().len(), count + 1, "{what}");
            let back = world.ground.brought_back.lock().unwrap().clone();
            let [(held, switched)] = &back[..] else {
                panic!("{what}: brought back once");
            };
            assert_eq!(*switched, step != Step::Fetch, "{what}");
            // What comes back from 0.1.0 reaches the server again before it starts.
            let open = world.ground.let_through.lock().unwrap().last().cloned();
            let is_open = open.unwrap().contains(&user(app));
            assert_eq!(is_open, before == "0.1.0", "{what}");
            assert_eq!(
                matches!(held.before, Before::Nothing),
                was.is_none(),
                "{what}"
            );
            assert_eq!(*world.ground.up.lock().unwrap(), up, "{what}");
            let now = world.app(app);
            assert_eq!(
                now.generation,
                was.as_ref().map_or(1, |was| was.generation + 1)
            );
            if let Some(was) = was {
                assert_eq!((now.form, now.approval), (was.form, was.approval), "{what}");
                assert_eq!(now.runs, was.runs, "{what}");
            } else {
                assert!(now.runs.is_empty() && now.approval.is_none(), "{what}");
            }
            let needed = now.approval.iter().map(hex).collect();
            keeps(&world, &needed, &what);
            // And the next one goes as if nothing had happened.
            world.ground.broken.lock().unwrap().clear();
            deploy(&mut world, app, two(3));
            assert_eq!(world.app(app).runs[0].digest, [3; 32], "{what}");
        }
    }
}

/// It died between the receipt and the state, or while it took the old things away: the new version stays, there is no
/// second receipt, and the old things go.
#[test]
fn a_crash_after_the_receipt_keeps_the_new_version() {
    for state_was_written in [true, false] {
        for app in ["web", "shop"] {
            let mut world = server();
            world.ground.shut(Step::Check);
            let (approval, code) = send(&mut world, app, at_8080(two(2)));
            assert_eq!(code, Ok(()));
            world.waits_at_the_gate();
            let during = world.app(app);
            world.ground.shut_tidy.store(true, Ordering::SeqCst);
            world.ground.open();
            let digest = digest_of(&approval);
            until("no receipt", || world.newest().digest == digest);
            until("no state", || world.app(app).approval == Some(digest));
            // Until the old things are gone it is busy, and it is seen as it runs now.
            assert!(world.app(app).open.is_some());
            let during_tidy = world.reported(app);
            assert_eq!(during_tidy.state, State::Running);
            assert_eq!(during_tidy.containers.len(), 2);
            let (_, code) = send(&mut world, app, two(3));
            assert_eq!(code, Err("busy".to_owned()));
            let journal = world.journal().len();
            world.stop();
            if !state_was_written {
                write(&world, &during);
            }
            world.ground.shut_tidy.store(false, Ordering::SeqCst);
            world.start();
            world.ends(app);

            assert_eq!(world.journal().len(), journal);
            assert!(world.ground.brought_back.lock().unwrap().is_empty());
            let now = world.app(app);
            assert_eq!((now.form, now.approval), (2, Some(digest)));
            // The app of 0.1.0 has its port from before.
            let port = if app == "shop" { 20_001 } else { 20_003 };
            assert_eq!(hosts(&now), [("web".to_owned(), "8080".to_owned(), port)]);
            assert_eq!(now.runs, world.newest_of(digest).images);
            assert_eq!(world.ground.tidied.lock().unwrap().len(), 1);
            assert_eq!(world.reported(app).state, State::Running);
            keeps(&world, &BTreeSet::from([hex(&digest)]), app);
        }
    }
}

/// The app does not come back after a crash: the receipt says so, and the app is not left busy.
#[test]
fn an_app_that_does_not_come_back_is_said() {
    let mut world = server();
    deploy(&mut world, "web", one(1));
    world.ground.shut(Step::Check);
    send(&mut world, "web", one(2)).1.unwrap();
    world.waits_at_the_gate();
    world.stop();
    world.ground.lost.lock().unwrap().insert("web".to_owned());
    world.ground.open();
    world.start();
    world.ends("web");
    assert_eq!(
        says(&world.newest()),
        (Kind::Intent, "failed", "interrupted")
    );
}

/// An app of 0.1.0 reaches the server itself, and one of today does not (C9 9.4). While it changes the filter stands
/// before it, and it opens again when the old version comes back.
#[test]
fn the_filter_follows_an_app_that_moves_to_today() {
    let let_through = |world: &World| world.ground.walls.lock().unwrap().1.clone();
    for fails in [false, true] {
        let mut world = server();
        let shop = user("shop");
        until("the monitor did not look", || {
            let_through(&world).contains(&shop)
        });
        if fails {
            world
                .ground
                .broken
                .lock()
                .unwrap()
                .insert("shop".to_owned());
        }
        deploy(&mut world, "shop", at_8080(one(1)));
        let asked: Vec<bool> = world
            .ground
            .let_through
            .lock()
            .unwrap()
            .iter()
            .map(|users| users.contains(&shop))
            .collect();
        let expected: &[bool] = if fails { &[false, true] } else { &[false] };
        assert_eq!(asked, expected);
        until("the filter does not follow", || {
            let_through(&world).contains(&shop) == fails
        });
        // The others are as they were.
        assert!(let_through(&world).contains(&user("blog")));
        assert_eq!(world.app("shop").form, if fails { 1 } else { 2 });
        // It keeps the port that people know, now under the name that its container has today.
        let name = if fails { "shop" } else { "web" };
        let own = (name.to_owned(), "8080".to_owned(), 20_001);
        assert_eq!(hosts(&world.app("shop")), [own]);
        let changes = world.ground.changes.lock().unwrap();
        assert_eq!(changes[0].new.ports[0].host, 20_001);
        assert_ne!(changes[0].check_ports[0].host, 20_001);
    }
}

/// An app that had been removed and whose data stayed: when the new version does not start, it is as gone as before.
#[test]
fn a_removed_app_stays_removed_when_its_deploy_fails() {
    let mut world = server();
    deploy(&mut world, "web", one(1));
    world.stop();
    let mut app = world.app("web");
    app.removed = Some(START - 50);
    app.data_kept = true;
    app.ports = Vec::new();
    app.runs = Vec::new();
    write(&world, &app);
    world.ground.forget("web.web");
    world.start();
    world
        .ground
        .broken_beside
        .lock()
        .unwrap()
        .insert("web".to_owned());
    deploy(&mut world, "web", one(2));
    let now = world.app("web");
    assert_eq!((now.removed, now.data_kept), (Some(START - 50), true));
    assert!(now.ports.is_empty() && now.runs.is_empty());
    assert_eq!((now.approval, world.newest().approval), (None, None));
    world.ground.broken_beside.lock().unwrap().clear();
    deploy(&mut world, "web", one(3));
    let now = world.app("web");
    assert_eq!((now.removed, now.data_kept), (None, false));
}

/// Two apps change at the same time, and neither gets a port of the other, also not for the first check. Together they
/// need all but one of the ports that there are.
#[test]
fn two_first_checks_do_not_meet() {
    let mut world = server();
    let mut rules = policy();
    rules.policy_version = 3;
    rules.app_ports_first = Some(20_000);
    rules.app_ports_last = Some(20_063);
    for environment in &mut rules.environments {
        *environment = Environment::new(&environment.name, Set::Normal);
    }
    world.write_policy(&rules);
    let mut many = one(1);
    many.page = None;
    many.containers[0].health = Some(Health::Running);
    let ports = (8001..=8015).map(|port| InnerPort { port, udp: false });
    many.containers[0].ports = ports.collect();
    world.ground.shut(Step::Fetch);
    send(&mut world, "web", many.clone()).1.unwrap();
    send(&mut world, "api", many).1.unwrap();
    until("not both at the gate", || {
        world.ground.waiting.load(Ordering::SeqCst) == 2
    });
    world.ground.open();
    world.ends("web");
    world.ends("api");
    let changes = world.ground.changes.lock().unwrap();
    let ports = changes.iter().flat_map(|change| {
        let all = change.new.ports.iter().chain(&change.check_ports);
        all.map(|port| port.host)
    });
    let ports: Vec<u16> = ports.collect();
    let different: BTreeSet<u16> = ports.iter().copied().collect();
    assert_eq!((ports.len(), different.len()), (60, 60), "{ports:?}");
}

/// The state had the new version already, and the journal is gone: nobody brings the old one back.
#[test]
fn the_state_counts_when_the_journal_is_lost() {
    let mut world = server();
    deploy(&mut world, "web", one(1));
    world.ground.shut_tidy.store(true, Ordering::SeqCst);
    let (approval, code) = send(&mut world, "web", one(2));
    assert_eq!(code, Ok(()));
    let digest = digest_of(&approval);
    until("no state", || world.app("web").approval == Some(digest));
    world.stop();
    world.ground.shut_tidy.store(false, Ordering::SeqCst);
    fs::remove_file(world.layout.state_dir.join("journal")).unwrap();
    world.start();
    world.ends("web");
    assert!(world.ground.brought_back.lock().unwrap().is_empty());
    let app = world.app("web");
    assert_eq!((app.approval, app.runs[0].digest), (Some(digest), [2; 32]));
}

/// Root and `swn` see an app of several containers.
#[test]
fn root_sees_an_app_of_today() {
    let mut world = server();
    deploy(&mut world, "web", two(1));
    let list = |world: &World| {
        let parts = world
            .root(Verb::Apps, &Hcall::default(), Vec::new())
            .unwrap();
        let text = String::from_utf8(parts[1].clone()).unwrap();
        let line = text.lines().find(|line| line.starts_with("web")).unwrap();
        line.to_owned()
    };
    assert!(list(&world).contains("running"));
    world.ground.set("web.db", false);
    world.restart();
    assert!(!list(&world).contains("running"));
    let call = Hcall {
        target: Target::App("web".to_owned()),
        ..Hcall::default()
    };
    let parts = world.root(Verb::Export, &call, Vec::new()).unwrap();
    let text = String::from_utf8(parts[1].clone()).unwrap();
    assert!(
        text.contains("team/web") && text.contains("team/db"),
        "{text}"
    );
}

/// A worker that never comes back: the writer gives up on it after the time that this app needs, and not after that of
/// the other actions.
#[test]
fn a_deploy_has_its_own_time() {
    let mut world = server();
    let mut slow = one(1);
    slow.containers[0].health_wait = Some(3600);
    deploy(&mut world, "web", slow);
    let limit = world.ground.changes.lock().unwrap()[0].limit();
    assert!(limit > ACTION_LIMIT * 2, "{limit:?}");
    world.ground.shut(Step::Check);
    send(&mut world, "web", one(2)).1.unwrap();
    world.waits_at_the_gate();
    world.stop();
    world.ground.open();
    until("the worker did not end", || {
        world.ground.waiting.load(Ordering::SeqCst) == 0
    });

    // A writer alone, so that the test says what time it is.
    world.ground.shut(Step::Back);
    let options = world.options();
    let (commands, _receiver) = sync_channel(8);
    let (mut writer, _) = Writer::start(Parts {
        layout: options.layout,
        units: options.units,
        system: options.system,
        runs: options.runs,
        table: Arc::default(),
        version: options.version,
        commands,
        log: options.log,
    })
    .unwrap();
    world.waits_at_the_gate();
    let began = Instant::now();
    writer.stop_overdue(began + ACTION_LIMIT + Duration::from_secs(120));
    assert!(world.app("web").open.is_some());
    writer.stop_overdue(began + limit * 2);
    assert!(world.app("web").open.is_none());
    assert_eq!(world.app("web").runs[0].digest, [1; 32]);
    world.ground.open();
}
