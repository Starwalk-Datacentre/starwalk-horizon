#![cfg(test)]
//! Clicks, the lock and the way back after a crash (contracts C2 9 and C10 6), on a server that had 0.1.0 before.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::Ordering;

use common::{APPS, START, World, lead, owner_key, policy, says, until};
use starwalk_node_priv::client::{self, ROOT_SOCKET};
use sw_docs::hcall::Direction;
use sw_docs::v2::appstate::{AppState, Open};
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::Click as Allowed;
use sw_docs::v2::receipt::{Kind, Receipt};
use sw_docs::v2::report::Docker;
use sw_docs::v2::wire::Parts;
use sw_docs::v2::{Action, State, Step};
use sw_sig::{Namespace, sha256};
use sw_testkit::TestKey;
use sw_testkit::before::App as OldApp;

/// The number, the epoch and `prev` of a receipt of either version.
fn place(bytes: &[u8]) -> (u32, u32, [u8; 32]) {
    match Receipt::parse(bytes) {
        Ok(new) => (new.epoch, new.rseq, new.prev),
        Err(_) => {
            let old = sw_docs::Receipt::parse(bytes).expect("a receipt of either version");
            (old.epoch, old.rseq, old.prev)
        }
    }
}

/// C9 `apps_of_0_1_0_keep_running`: an update of the helper touches no app, and the first report says how each of them
/// runs.
#[test]
fn apps_of_0_1_0_keep_running() {
    let mut world = World::of_0_1_0();
    let units = |world: &World| -> Vec<(Vec<u8>, i64)> {
        APPS.iter()
            .map(|app| world.base.join(format!("units/starwalk-{app}.service")))
            .map(|unit| {
                (
                    fs::read(&unit).unwrap(),
                    fs::metadata(&unit).unwrap().mtime_nsec(),
                )
            })
            .collect()
    };
    let before = units(&world);
    world.start();
    assert_eq!(world.ground.asked(), Vec::<String>::new());
    assert_eq!(units(&world), before);
    let report = world.report();
    let names: Vec<_> = report.apps.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, APPS);
    for (number, app) in (1..).zip(&report.apps) {
        assert_eq!(
            (app.form, app.generation, app.state),
            (1, 1, State::Running)
        );
        assert_eq!(app.containers[0].digest, [number; 32]);
        assert_eq!(app.containers[0].name, app.name);
        assert_eq!(app.ports.len(), 1);
        assert!(app.fits && app.approval.is_none() && app.doing.is_none());
    }
    assert_eq!(report.agent_version, (0, 2, 0));
    assert_eq!(
        (report.cores, report.memory_mb, report.disk_free_mb),
        (4, 7941, 41_000)
    );
    assert_eq!((report.state.as_str(), report.locked), ("ok", None));
    assert_eq!((report.docker, report.cut), (Docker::Found, false));
    // The rules of 0.1.0 allow no click, and nobody adds one on the way.
    assert!(report.environments.iter().all(|e| e.clicks.is_empty()));
    assert_eq!(
        world.press(Action::Stop, "shop").unwrap_err(),
        "click_denied"
    );
    assert_eq!(world.report().clicks_refused, 1);
    assert!(world.ground.is_up("shop"));
}

/// The receipts of 0.1.0 stay as they are, and the first one of today hangs on the last of them.
#[test]
fn chain_across_two_versions() {
    let mut world = World::updated();
    world.press(Action::Restart, "blog").unwrap();
    world.ends("blog");
    let journal = world.journal();
    let old = journal
        .iter()
        .take_while(|r| sw_docs::Receipt::parse(r).is_ok())
        .count();
    // The rules at the enrolment and three deploys, then the new rules and the click.
    assert_eq!((old, journal.len()), (4, 6));
    assert!(journal[old..].iter().all(|r| Receipt::parse(r).is_ok()));
    let mut before = [0; 32];
    let epoch = place(&journal[0]).0;
    for (number, receipt) in (1..).zip(&journal) {
        assert_eq!(place(receipt), (epoch, number, before));
        before = sha256(receipt).unwrap();
    }
    let report = world.report();
    assert_eq!((report.epoch, report.rseq), (epoch, 6));
    assert_eq!(report.rdigest, before);
    // The same after another start.
    world.stop();
    world.start();
    assert_eq!(world.journal(), journal);
    world.act(Action::Lock, Target::Server).unwrap();
    assert_eq!(world.newest().prev, before);
}

/// A click: the answer comes at once, the receipt at the end, and the report says both.
#[test]
fn a_click_stops_and_starts_an_app() {
    let mut world = World::updated();
    world.ground.shut(Step::Start);
    let stop = world.click(Action::Stop, "shop");
    assert_eq!(world.send(&stop).unwrap().len(), 1);
    world.waits_at_the_gate();
    let doing = world.reported("shop").doing.expect("it is at work");
    assert_eq!(
        (doing.action, doing.step),
        (Action::Stop, Some(Step::Start))
    );
    // One action for an app, and the other apps are free.
    assert_eq!(world.press(Action::Restart, "shop").unwrap_err(), "busy");
    assert_eq!(world.send(&stop).unwrap_err(), "replayed");
    world.ground.open();
    world.ends("shop");
    let receipt = world.newest();
    assert_eq!(says(&receipt), (Kind::Click, "applied", "ok"));
    assert_eq!(receipt.action, Some(Action::Stop));
    assert_eq!(receipt.reference.as_ref(), Some(&stop.id));
    assert_eq!(receipt.by.as_deref(), Some("admin-lead"));
    assert_eq!(receipt.digest, sha256(&stop.to_bytes().unwrap()).unwrap());
    assert_eq!(receipt.target, Target::App("shop".to_owned()));
    assert_eq!(receipt.images.len(), 1);
    assert_eq!((receipt.generation, receipt.policy_version), (None, 2));
    assert!(receipt.signatures.is_empty());
    let shop = world.reported("shop");
    assert_eq!((shop.state, shop.doing), (State::Stopped, None));
    assert!(world.app("shop").stopped);
    // It stays stopped over a start of the helper, and nothing is asked of the app.
    world.stop();
    world.ground.asked();
    world.start();
    assert_eq!(world.reported("shop").state, State::Stopped);
    assert_eq!(world.ground.asked(), Vec::<String>::new());
    assert_eq!(
        world.press(Action::Stop, "shop").unwrap_err(),
        "nothing_to_do"
    );
    assert_eq!(world.send(&stop).unwrap_err(), "replayed");

    world.press(Action::Start, "shop").unwrap();
    world.ends("shop");
    assert_eq!(world.reported("shop").state, State::Running);
    // An app that does not come up is `failed`, and stays what it was before: not stopped by anybody.
    world
        .ground
        .broken
        .lock()
        .unwrap()
        .insert("shop".to_owned());
    world.press(Action::Restart, "shop").unwrap();
    world.ends("shop");
    assert_eq!(
        says(&world.newest()),
        (Kind::Click, "failed", "start_failed")
    );
    assert_eq!(world.reported("shop").state, State::Failed);
    // One that somebody had stopped is stopped again.
    world.press(Action::Stop, "shop").unwrap();
    world.ends("shop");
    world.press(Action::Start, "shop").unwrap();
    world.ends("shop");
    assert_eq!(
        says(&world.newest()),
        (Kind::Click, "rolled_back", "start_failed")
    );
    assert_eq!(world.reported("shop").state, State::Stopped);
    // A click has no receipt that `find` gives out (C10 4.2).
    let call = Hcall {
        digest: Some(sha256(&stop.to_bytes().unwrap()).unwrap()),
        ..Hcall::default()
    };
    assert_eq!(
        world.agent(Verb::Find, &call, Vec::new()).unwrap_err(),
        "not_found"
    );
}

/// The lock: Horizon can set it, and only root here can end it. Root's own commands go on.
#[test]
fn the_lock_holds_and_root_goes_on() {
    let mut world = World::updated();
    let parts = world.press(Action::Lock, "").unwrap();
    let receipt = world.receipt(&parts);
    assert_eq!(says(&receipt), (Kind::Click, "applied", "ok"));
    assert_eq!(
        (receipt.action, &receipt.target),
        (Some(Action::Lock), &Target::Server)
    );
    assert_eq!(world.report().locked, Some(START));
    for verb in [Action::Stop, Action::Restart] {
        assert_eq!(world.press(verb, "shop").unwrap_err(), "locked");
    }
    // Over a start too.
    world.stop();
    world.start();
    assert_eq!(world.press(Action::Stop, "shop").unwrap_err(), "locked");

    let shop = || Target::App("shop".to_owned());
    let stopped = world.act(Action::Stop, shop()).unwrap();
    assert_eq!(says(&stopped), (Kind::Local, "applied", "ok"));
    assert_eq!((stopped.reference, stopped.by), (None, None));
    assert_eq!(
        stopped.digest,
        sha256(&policy().to_bytes().unwrap()).unwrap()
    );
    assert!(!world.ground.is_up("shop"));
    assert_eq!(
        world.act(Action::Stop, shop()).unwrap_err(),
        "nothing_to_do"
    );
    assert_eq!(
        world.act(Action::Restart, shop()).unwrap_err(),
        "nothing_to_do"
    );
    let nobody = Target::App("nobody".to_owned());
    assert_eq!(world.act(Action::Stop, nobody).unwrap_err(), "unknown_app");
    let unlocked = world.act(Action::Unlock, Target::Server).unwrap();
    assert_eq!(unlocked.action, Some(Action::Unlock));
    assert_eq!(
        world.act(Action::Unlock, Target::Server).unwrap_err(),
        "nothing_to_do"
    );
    assert_eq!(world.report().locked, None);
    world.press(Action::Start, "shop").unwrap();
    world.ends("shop");
    assert!(world.ground.is_up("shop"));
    // Root waits for the end, and hears that it went wrong.
    world
        .ground
        .broken
        .lock()
        .unwrap()
        .insert("blog".to_owned());
    let failed = world
        .act(Action::Restart, Target::App("blog".to_owned()))
        .unwrap();
    assert_eq!(says(&failed), (Kind::Local, "failed", "start_failed"));
}

/// The helper stops in each step of each action. After the next start the app is as it was before, there is one
/// receipt, and the app takes clicks again.
#[test]
fn a_crash_in_each_step_brings_the_app_back() {
    let steps = [
        (Action::Stop, Step::Start, false),
        (Action::Restart, Step::Start, false),
        (Action::Restart, Step::Check, false),
        (Action::Start, Step::Start, true),
        (Action::Start, Step::Check, true),
        (Action::Start, Step::Back, true),
    ];
    std::thread::scope(|scope| {
        for (verb, step, stopped) in steps {
            for by_root in [false, true] {
                scope.spawn(move || crash_at(verb, step, stopped, by_root));
            }
        }
    });
}

fn crash_at(verb: Action, step: Step, stopped: bool, by_root: bool) {
    let what = format!("{verb:?} at {step:?}, by root: {by_root}");
    let mut world = World::updated();
    if stopped {
        world.press(Action::Stop, "shop").unwrap();
        world.ends("shop");
    }
    if step == Step::Back {
        world
            .ground
            .broken
            .lock()
            .unwrap()
            .insert("shop".to_owned());
    }
    let before = world.journal().len();
    world.ground.shut(step);
    let click = world.click(verb, "shop");
    if by_root {
        let door = world.layout.run_dir.join(ROOT_SOCKET);
        let call = Hcall {
            verb: Some(verb),
            target: Target::App("shop".to_owned()),
            ..Hcall::default()
        };
        // It waits for the end, which never comes.
        std::thread::spawn(move || client::call(&door, Verb::Act, &call, Vec::new()));
    } else {
        world.send(&click).unwrap();
    }
    world.waits_at_the_gate();
    world.stop();
    let open = world.app("shop").open.expect(&what);
    assert_eq!((open.action, open.step), (verb, step), "{what}");
    world.ground.open();
    until("the worker did not end", || {
        world.ground.waiting.load(Ordering::SeqCst) == 0
    });
    world.ground.broken.lock().unwrap().clear();
    world.ground.asked();
    world.start();
    world.ends("shop");
    assert_eq!(
        world.ground.asked(),
        [format!("back shop stopped={stopped}")],
        "{what}"
    );
    assert_eq!(world.ground.is_up("shop"), !stopped, "{what}");
    assert_eq!(world.app("shop").stopped, stopped, "{what}");
    assert_eq!(world.journal().len(), before + 1, "{what}");
    let receipt = world.newest();
    let kind = if by_root { Kind::Local } else { Kind::Click };
    assert_eq!(
        says(&receipt),
        (kind, "rolled_back", "interrupted"),
        "{what}"
    );
    assert_eq!(receipt.action, Some(verb), "{what}");
    assert_eq!(receipt.reference, (!by_root).then_some(click.id), "{what}");
    let other = if stopped { Action::Start } else { Action::Stop };
    world.press(other, "shop").unwrap();
    world.ends("shop");
    assert_eq!(world.newest().result, "applied", "{what}");
}

/// The crash came after the receipt: nothing is done again, and the file takes over what the receipt says.
#[test]
fn a_receipt_that_is_there_only_clears_the_record() {
    let mut world = World::updated();
    let before = world.app("shop");
    let rseq = world.report().rseq;
    let click = world.click(Action::Stop, "shop");
    world.send(&click).unwrap();
    world.ends("shop");
    world.stop();
    let file = world.layout.state_dir.join("apps/shop");
    let open = AppState {
        open: Some(Open {
            id: Some(click.id.clone()),
            digest: sha256(&click.to_bytes().unwrap()).unwrap(),
            action: Action::Stop,
            step: Step::Start,
            rseq,
            copy: None,
        }),
        ..before
    };
    fs::write(&file, open.to_bytes().unwrap()).unwrap();
    let journal = fs::read(world.layout.state_dir.join("journal")).unwrap();
    world.ground.asked();
    world.start();
    assert_eq!(
        fs::read(world.layout.state_dir.join("journal")).unwrap(),
        journal
    );
    let shop = world.app("shop");
    assert!(shop.stopped && shop.open.is_none());
    assert_eq!(world.ground.asked(), Vec::<String>::new());
    assert_eq!(world.reported("shop").state, State::Stopped);
}

/// 0.1.0 was stopped for the update in the middle of a deploy. The receipt that it owed is written, once.
#[test]
fn an_action_that_0_1_0_left_open_gets_its_receipt() {
    let notes = OldApp {
        name: "notes",
        number: 9,
        ended: false,
    };
    let [blog, shop, wiki] =
        [("blog", 1), ("shop", 2), ("wiki", 3)].map(|(app, number)| OldApp::running(app, number));
    let mut world = World::before(&[blog, notes, shop, wiki]);
    world.start();
    world.ends("notes");
    until("the bound was not set back", || {
        world
            .ground
            .asked
            .lock()
            .unwrap()
            .contains(&"settle notes".to_owned())
    });
    let journal = world.journal();
    assert_eq!(journal.len(), 5);
    let receipt = world.newest();
    assert_eq!(says(&receipt), (Kind::Intent, "failed", "interrupted"));
    assert_eq!(receipt.action, Some(Action::Deploy));
    assert_eq!(
        receipt.reference.as_deref(),
        Some("7k2f9qxm4a8b6c3d5e1g0h2009")
    );
    assert_eq!(receipt.generation, Some(1));
    // The approval's digest finds it, as Horizon will ask.
    let call = Hcall {
        digest: Some(receipt.digest),
        ..Hcall::default()
    };
    let found = world.agent(Verb::Find, &call, Vec::new()).unwrap();
    assert_eq!(world.receipt(&found), receipt);
    world.stop();
    world.start();
    assert_eq!(world.journal(), journal);
}

/// One app's file is damaged. It runs on, a click can only stop it, and the others are as they were.
#[test]
fn one_damaged_app_leaves_the_others() {
    type Harm = fn(&[u8]) -> Vec<u8>;
    let harms: [(&str, Harm); 3] = [
        ("empty", |_| Vec::new()),
        ("cut in the middle", |bytes| {
            bytes[..bytes.len() / 2].to_vec()
        }),
        ("of a version to come", |bytes| {
            let text = String::from_utf8(bytes.to_vec()).unwrap();
            text.replacen("version = 1", "version = 9", 1).into_bytes()
        }),
    ];
    for (what, harm) in harms {
        let mut world = World::updated();
        world.stop();
        let file = world.layout.state_dir.join("apps/shop");
        let harmed = harm(&fs::read(&file).unwrap());
        fs::write(&file, &harmed).unwrap();
        let others = |world: &World| ["blog", "wiki"].map(|app| world.app(app));
        let before = others(&world);
        let locked = world.state().locked;
        world.ground.asked();
        world.start();
        assert_eq!(world.ground.asked(), Vec::<String>::new(), "{what}");
        assert_eq!(others(&world), before, "{what}");
        assert_eq!(world.state().locked, locked, "{what}");
        let report = world.report();
        assert_eq!(report.state, "ok", "{what}");
        let names: Vec<_> = report.apps.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["blog", "wiki"], "{what}");
        assert!(world.ground.is_up("shop"), "{what}");

        // Another app works as before.
        world.press(Action::Restart, "blog").unwrap();
        world.ends("blog");
        assert_eq!(
            says(&world.newest()),
            (Kind::Click, "applied", "ok"),
            "{what}"
        );
        // The damaged one can be stopped, by a click and by root, and nothing else.
        for verb in [Action::Start, Action::Restart] {
            assert_eq!(world.press(verb, "shop").unwrap_err(), "policy_denied");
            let refused = world.act(verb, Target::App("shop".to_owned()));
            assert_eq!(refused.unwrap_err(), "policy_denied");
        }
        let receipts = world.journal().len();
        world.press(Action::Stop, "shop").unwrap();
        until("the stop did not end", || world.journal().len() > receipts);
        assert!(!world.ground.is_up("shop"), "{what}");
        let receipt = world.newest();
        assert_eq!(says(&receipt), (Kind::Click, "applied", "ok"), "{what}");
        assert_eq!(receipt.target, Target::App("shop".to_owned()));
        assert!(receipt.images.is_empty());
        // Nobody wrote over what a person may still want to look at.
        assert_eq!(fs::read(&file).unwrap(), harmed, "{what}");
    }
}

/// The whole state is lost: the server is locked and waits, and the apps are still known.
#[test]
fn a_lost_state_locks_the_server() {
    let mut world = World::updated();
    let epoch = world.report().epoch;
    let seq = world.report().seq;
    world.stop();
    fs::write(world.layout.state_dir.join("state"), b"not a state\n").unwrap();
    world.start();
    let report = world.report();
    assert_eq!(
        (report.state.as_str(), report.locked),
        ("quarantine", Some(START))
    );
    assert_eq!(report.epoch, epoch);
    assert!(report.seq > seq);
    assert_eq!(report.apps.len(), 3);
    assert_eq!(world.press(Action::Stop, "shop").unwrap_err(), "locked");
    // The journal too: a new epoch, and its first receipt says so.
    world.stop();
    let journal = world.layout.state_dir.join("journal");
    let bytes = fs::read(&journal).unwrap();
    fs::write(&journal, &bytes[40..]).unwrap();
    world.start();
    assert!(world.report().epoch > epoch);
    let first = Receipt::parse(&world.journal()[0]).unwrap();
    assert_eq!(says(&first), (Kind::Local, "changed", "journal_reset"));
    assert_eq!((first.rseq, first.prev), (1, [0; 32]));
}

/// An approval gets a signed refusal: this build carries none out. A bundle narrows, and one that widens is refused.
#[test]
fn approvals_wait_and_bundles_narrow() {
    let mut world = World::updated();
    let item = b"format = starwalk-intent\nversion = 2\n";
    let by = |key: TestKey| key.sign_hardware(Namespace::Intent, item, 0x01, 1).unwrap();
    let refused = world.receipt(&world.decide("intent", item, vec![by(lead())]).unwrap());
    assert_eq!(says(&refused), (Kind::Intent, "refused", "bad_version"));
    assert_eq!(refused.signatures[0].person.as_deref(), Some("admin-lead"));
    assert_eq!(refused.digest, sha256(item).unwrap());
    let stranger = world.receipt(&world.decide("intent", item, vec![by(owner_key())]).unwrap());
    assert_eq!(says(&stranger), (Kind::Intent, "refused", "unknown_signer"));
    // A count that is not the number of parts.
    let call = Hcall {
        kind: Some("intent".to_owned()),
        parts: Some(Parts {
            files: None,
            list: None,
            signatures: 2,
        }),
        ..Hcall::default()
    };
    let short = world.agent(Verb::Decide, &call, vec![item.to_vec(), by(lead())]);
    assert_eq!(short.unwrap_err(), "bad_format");

    let mut narrow = policy();
    narrow.policy_version = 3;
    narrow.environments[0].clicks = vec![Allowed::Restart];
    let bytes = narrow.to_bytes().unwrap();
    let installed = world.bundle(&bytes, &owner_key());
    assert_eq!(says(&installed), (Kind::Bundle, "installed", "ok"));
    assert_eq!(installed.policy_version, 3);
    assert_eq!(world.report().policy_source, "bundle");
    assert_eq!(
        world.press(Action::Stop, "shop").unwrap_err(),
        "click_denied"
    );
    // The same again gives the receipt of the first time.
    let again = world.bundle(&bytes, &owner_key());
    assert_eq!(again, installed);
    let mut wide = policy();
    wide.policy_version = 4;
    let refused = world.bundle(&wide.to_bytes().unwrap(), &owner_key());
    assert_eq!(refused.result, "refused");
    assert_eq!(world.report().policy_version, 3);
    // Root may widen, by hand.
    world.write_policy(&wide);
    let parts = world
        .root(Verb::Reload, &Hcall::default(), Vec::new())
        .unwrap();
    assert_eq!(
        says(&world.receipt(&parts)),
        (Kind::Local, "changed", "policy_changed")
    );
    world.press(Action::Stop, "shop").unwrap();
    // A file that cannot be used leaves the rules, and the answer says what is wrong.
    fs::write(
        world.layout.etc_dir.join("policy"),
        b"format = starwalk-policy\n",
    )
    .unwrap();
    let parts = world
        .root(Verb::Reload, &Hcall::default(), Vec::new())
        .unwrap();
    let answer = Hcall::parse(&parts[0], Verb::Reload, Direction::Answer).unwrap();
    assert!(answer.invalid.is_some() && parts.len() == 1);
    let report = world.report();
    assert_eq!(
        (report.state.as_str(), report.policy_version),
        ("policy_invalid", 4)
    );
}

/// A server that never ran 0.1.0 is enrolled by the helper of today. Enrolled again, it keeps its apps.
#[test]
fn a_new_server_is_enrolled() {
    let mut world = World::empty();
    world.start();
    assert_eq!(world.press(Action::Lock, "").unwrap_err(), "not_enrolled");
    world.enrol(&policy().to_bytes().unwrap()).unwrap();
    let report = world.report();
    assert_eq!((report.rseq, report.seq, report.apps.len()), (1, 1, 0));
    assert_eq!(report.state, "ok");
    assert_eq!(world.enrol_begin(false).unwrap_err(), "already_enrolled");

    // Again, while an app stops, and the helper crashes: the receipt still comes, and once.
    let mut world = World::updated();
    let epoch = world.report().epoch;
    world.ground.shut(Step::Start);
    world.press(Action::Stop, "shop").unwrap();
    world.waits_at_the_gate();
    world.system.now.fetch_add(60, Ordering::SeqCst);
    world.enrol_again().unwrap();
    assert_eq!(world.app("shop").open.unwrap().rseq, 0);
    world.ground.open();
    world.ends("shop");
    let report = world.report();
    assert!(report.epoch > epoch);
    assert_eq!((report.rseq, report.apps.len()), (2, 3));
    assert_eq!(says(&world.newest()), (Kind::Click, "applied", "ok"));
}

/// The doors: a verb of the other one, a call that breaks its form, and too many reports.
#[test]
fn the_doors_of_version_2() {
    let mut world = World::updated();
    let lock = Hcall {
        verb: Some(Action::Unlock),
        target: Target::Server,
        ..Hcall::default()
    };
    // Unlocking is root's alone: at the agent's door the verb is not known.
    assert_eq!(
        world.agent(Verb::Act, &lock, Vec::new()).unwrap_err(),
        "wrong_door"
    );
    let click = world.click(Action::Stop, "shop").to_bytes().unwrap();
    let wrong = world.root(Verb::Click, &Hcall::default(), vec![click]);
    assert_eq!(wrong.unwrap_err(), "wrong_door");
    let broken = world.agent(
        Verb::Click,
        &Hcall::default(),
        vec![b"stop shop\n".to_vec()],
    );
    assert_eq!(broken.unwrap_err(), "bad_format");
    let call = Hcall {
        cert_expires: Some(START),
        ..Hcall::default()
    };
    let answers: Vec<_> = (0..41)
        .map(|_| world.agent(Verb::Report, &call, Vec::new()))
        .collect();
    assert!(answers[..40].iter().all(Result::is_ok));
    assert_eq!(answers[40].as_ref().unwrap_err(), "busy");
    // Stopping an app is not held back by them.
    world.press(Action::Stop, "shop").unwrap();
}
