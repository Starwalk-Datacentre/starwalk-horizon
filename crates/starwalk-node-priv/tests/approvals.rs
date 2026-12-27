#![cfg(test)]
//! Approvals through the real helper (contracts C2 5 and C10 4.2): what it carries out, what it writes down, and that
//! a refused one changes nothing. Each refusal by itself is in `sw-policy`, `tests/v2_approval.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::sync::atomic::Ordering;

use common::{NODE, START, World, lead, owner_key, policy, says};
use sw_docs::v2::approval::{Ask, Change, List};
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::receipt::{Kind, Receipt};
use sw_docs::v2::wire::Parts;
use sw_docs::v2::{Action, State, Step};
use sw_sig::{Namespace, sha256};

/// A signed action: the answer comes at once, the receipt at the end, with everybody who signed.
#[test]
fn a_signed_action_is_carried_out() {
    let mut world = World::updated();
    let stop = world.changes("shop", 2, Change::Stop);
    world.ground.shut(Step::Start);
    assert_eq!(world.signed_by(&lead(), &stop).unwrap().len(), 1);
    world.waits_at_the_gate();
    let open = world.app("shop").open.expect("it is at work");
    let digest = sha256(&stop.to_bytes().unwrap()).unwrap();
    assert_eq!((open.id.as_ref(), open.digest), (Some(&stop.id), digest));
    // Horizon sends it again when it hears nothing.
    let again = world.signed_by(&lead(), &stop);
    assert_eq!(says(&world.receipt(&again.unwrap())).2, "replayed");
    world.ground.open();
    world.ends("shop");

    let receipt = world.newest();
    assert_eq!(says(&receipt), (Kind::Intent, "applied", "ok"));
    assert_eq!((receipt.digest, receipt.by.as_ref()), (digest, None));
    assert_eq!(receipt.reference.as_ref(), Some(&stop.id));
    assert_eq!(receipt.action, Some(Action::Stop));
    assert_eq!(receipt.target, Target::App("shop".to_owned()));
    assert_eq!(receipt.generation, Some(2));
    let signature = &receipt.signatures[0];
    assert_eq!(signature.person.as_deref(), Some("admin-lead"));
    assert_eq!((signature.flags, signature.counter), (Some(1), Some(7)));
    assert_eq!(
        (signature.result.as_str(), signature.list),
        ("counted", None)
    );
    assert_eq!(receipt.signatures.len(), 1);

    let shop = world.app("shop");
    assert_eq!((shop.generation, shop.stopped, shop.form), (2, true, 1));
    assert_eq!(shop.used.len(), 1);
    assert!(!world.ground.is_up("shop"));
    assert_eq!(world.reported("shop").state, State::Stopped);
    // An older one does not come through any more, and a newer one does.
    let old = world.changes("shop", 2, Change::Start);
    let refused = world.receipt(&world.signed_by(&lead(), &old).unwrap());
    assert_eq!(says(&refused), (Kind::Intent, "refused", "old_generation"));
    let new = world.changes("shop", 3, Change::Start);
    world.signed_by(&lead(), &new).unwrap();
    world.ends("shop");
    assert!(world.ground.is_up("shop"));
    assert_eq!(world.app("shop").generation, 3);
}

/// What the helper does after it stopped in the middle of a signed action.
#[test]
fn a_crash_in_a_signed_action_brings_the_app_back() {
    let mut world = World::updated();
    let restart = world.changes("shop", 2, Change::Restart);
    world.ground.shut(Step::Check);
    world.signed_by(&lead(), &restart).unwrap();
    world.waits_at_the_gate();
    world.stop();
    world.ground.open();
    world.start();
    world.ends("shop");
    let receipt = world.newest();
    assert_eq!(says(&receipt), (Kind::Intent, "rolled_back", "interrupted"));
    assert_eq!(receipt.reference.as_ref(), Some(&restart.id));
    assert!(world.ground.is_up("shop"));
    // It is never run again.
    let again = world.signed_by(&lead(), &restart).unwrap();
    assert_eq!(says(&world.receipt(&again)).2, "replayed");
}

/// A refused approval says what it was about once somebody known signed it, and it changes nothing.
#[test]
fn a_refused_approval_changes_nothing() {
    let mut world = World::updated();
    let files = |world: &World| {
        let folder = &world.layout.state_dir;
        (
            fs::read(folder.join("apps/shop")).unwrap(),
            fs::read(folder.join("state")).unwrap(),
        )
    };
    let before = files(&world);
    let good = world.changes("shop", 2, Change::Stop);
    let stranger = world.receipt(&world.signed_by(&owner_key(), &good).unwrap());
    assert_eq!(says(&stranger), (Kind::Intent, "refused", "unknown_signer"));
    assert_eq!(
        (&stranger.target, &stranger.reference),
        (&Target::Server, &None)
    );
    assert_eq!((stranger.action, stranger.generation), (None, None));

    let mut other = good.clone();
    other.node = "app-2".to_owned();
    let mut early = good.clone();
    early.created += 61;
    early.expires += 61;
    let unknown = world.changes("nobody", 1, Change::Stop);
    for (approval, code) in [
        (other, "wrong_node"),
        (early, "not_yet"),
        (unknown, "unknown_app"),
        (world.changes("shop", 1, Change::Stop), "old_generation"),
        (world.changes("shop", 1002, Change::Stop), "generation_gap"),
        (world.changes("shop", 2, Change::Start), "nothing_to_do"),
        // Allowed, and not built yet: its id is not used and nothing is touched.
        (
            world.changes("shop", 2, Change::Remove { delete: true }),
            "bad_version",
        ),
    ] {
        let refused = world.receipt(&world.signed_by(&lead(), &approval).unwrap());
        assert_eq!(says(&refused), (Kind::Intent, "refused", code));
        assert_eq!(refused.reference.as_ref(), Some(&approval.id), "{code}");
        assert_eq!(refused.action, Some(approval.action()));
        assert_eq!(refused.generation, approval.app().map(|of| of.generation));
        assert_eq!(refused.signatures.len(), 1);
    }
    assert_eq!(files(&world), before);
    // systemd says that the clock is not synchronised. The helper asks it at its start and every few seconds.
    world.system.synced.store(false, Ordering::SeqCst);
    world.restart();
    let refused = world.receipt(&world.signed_by(&lead(), &good).unwrap());
    assert_eq!(says(&refused).2, "clock");
    world.system.synced.store(true, Ordering::SeqCst);
    world.restart();
    assert_eq!(world.ground.asked(), Vec::<String>::new());
    // The approval that a wrong clock held up is still good.
    world.signed_by(&lead(), &good).unwrap();
    world.ends("shop");
    assert!(!world.ground.is_up("shop"));
}

/// While something is being done to an app the next approval gets no receipt: Horizon sends it again.
#[test]
fn an_approval_waits_for_the_one_before() {
    let mut world = World::updated();
    let first = world.changes("shop", 2, Change::Restart);
    let second = world.changes("shop", 3, Change::Restart);
    world.ground.shut(Step::Start);
    world.signed_by(&lead(), &first).unwrap();
    world.waits_at_the_gate();
    let receipts = world.journal().len();
    assert_eq!(world.signed_by(&lead(), &second).unwrap_err(), "busy");
    assert_eq!(world.journal().len(), receipts);
    world.ground.open();
    world.ends("shop");
    world.signed_by(&lead(), &second).unwrap();
    world.ends("shop");
    assert_eq!(world.app("shop").generation, 3);
}

/// One touch over a list stands for each approval that it names, and the receipt names the list.
#[test]
fn one_touch_for_two_apps() {
    let mut world = World::updated();
    let both = ["shop", "blog"].map(|app| world.changes(app, 2, Change::Stop));
    let texts = both.each_ref().map(|one| one.to_bytes().unwrap());
    let approvals = texts.iter().map(|text| sha256(text).unwrap()).collect();
    let list = List { approvals }.to_bytes().unwrap();
    let over = lead()
        .sign_hardware(Namespace::List, &list, 0x01, 1)
        .unwrap();
    let send = |world: &World, text: &[u8]| {
        world.decide_with(
            "intent",
            text,
            None,
            Vec::new(),
            Some((&list, vec![over.clone()])),
        )
    };
    for (app, text) in ["shop", "blog"].iter().zip(&texts) {
        assert_eq!(send(&world, text).unwrap().len(), 1);
        world.ends(app);
        let receipt = world.newest();
        assert_eq!(says(&receipt), (Kind::Intent, "applied", "ok"));
        let signature = &receipt.signatures[0];
        assert_eq!(signature.list, Some(sha256(&list).unwrap()));
        assert_eq!(signature.result, "counted");
        assert!(!world.ground.is_up(app));
    }
    let third = world.changes("wiki", 2, Change::Stop).to_bytes().unwrap();
    let refused = world.receipt(&send(&world, &third).unwrap());
    assert_eq!(says(&refused).2, "not_in_list");
    assert!(world.ground.is_up("wiki"));
}

/// The parts must be exactly the ones that the call names. Files are handed on, and the action here wants none.
#[test]
fn parts_that_do_not_fit() {
    let mut world = World::updated();
    let text = world.changes("shop", 2, Change::Stop).to_bytes().unwrap();
    let own = || {
        lead()
            .sign_hardware(Namespace::Intent, &text, 0x01, 1)
            .unwrap()
    };
    let list = List {
        approvals: [sha256(&text).unwrap(), [1; 32]].into(),
    };
    let list = list.to_bytes().unwrap();
    let send = |files, list, signatures, parts| {
        let call = Hcall {
            kind: Some("intent".to_owned()),
            parts: Some(Parts {
                files,
                list,
                signatures,
            }),
            ..Hcall::default()
        };
        world.agent(Verb::Decide, &call, parts)
    };
    let digest = sha256(&list).unwrap();
    for (files, over, signatures, parts) in [
        // One signature too few, and one part too many.
        (None, None, 2, vec![text.clone(), own()]),
        (None, None, 1, vec![text.clone(), own(), own()]),
        // Another list than the one that is named.
        (
            None,
            Some(([3; 32], 1)),
            0,
            vec![text.clone(), list.clone(), own()],
        ),
        // Another size of the files.
        (Some(4), None, 1, vec![text.clone(), b"abc".to_vec(), own()]),
        // The list is missing.
        (None, Some((digest, 1)), 1, vec![text.clone(), own(), own()]),
    ] {
        let answer = send(files, over, signatures, parts);
        assert_eq!(answer.unwrap_err(), "bad_format");
    }
    let before = world.journal().len();
    let parts = vec![text.clone(), b"abc".to_vec(), own()];
    let refused = world.receipt(&send(Some(3), None, 1, parts).unwrap());
    assert_eq!(says(&refused), (Kind::Intent, "refused", "bad_format"));
    assert_eq!(world.journal().len(), before + 1);
    assert!(world.ground.is_up("shop"));
}

/// A lock ends by a touch that names it, and nothing else.
#[test]
fn a_signed_unlock() {
    let mut world = World::updated();
    world.press(Action::Lock, "").unwrap();
    assert_eq!(world.report().locked, Some(START));
    let wrong = world.approval(Ask::Unlock(START - 1));
    let refused = world.receipt(&world.signed_by(&lead(), &wrong).unwrap());
    assert_eq!(says(&refused).2, "nothing_to_do");
    assert_eq!(world.report().locked, Some(START));

    let right = world.approval(Ask::Unlock(START));
    let done = world.receipt(&world.signed_by(&lead(), &right).unwrap());
    assert_eq!(says(&done), (Kind::Intent, "applied", "ok"));
    assert_eq!(
        (done.action, &done.target, done.generation),
        (Some(Action::Unlock), &Target::Server, None)
    );
    assert_eq!(done.reference.as_ref(), Some(&right.id));
    assert_eq!(done.node, NODE);
    assert_eq!(world.report().locked, None);
    world.press(Action::Stop, "shop").unwrap();
    world.ends("shop");
    // Horizon locks it again in the same second, and keeps the old touch.
    world.press(Action::Lock, "").unwrap();
    world.restart();
    let replayed = world.receipt(&world.signed_by(&lead(), &right).unwrap());
    assert_eq!(says(&replayed).2, "replayed");
    assert_eq!(world.report().locked, Some(START));
}

/// After the state was lost no approval counts, until the longest one that was given out has ended.
#[test]
fn lost_state_takes_no_approval() {
    let mut world = World::updated();
    world.stop();
    fs::write(world.layout.state_dir.join("state"), b"nothing").unwrap();
    world.start();
    let unlock = world.approval(Ask::Unlock(START));
    let refused = world.receipt(&world.signed_by(&lead(), &unlock).unwrap());
    assert_eq!(says(&refused).2, "state_lost");
    let until = world.state().quarantine_until.expect("it waits");
    assert!(until >= START + u64::from(policy().max_validity));
    assert_eq!(world.report().locked, Some(START));
    world.system.now.store(until, Ordering::SeqCst);
    let unlock = world.approval(Ask::Unlock(START));
    let done = world.receipt(&world.signed_by(&lead(), &unlock).unwrap());
    assert_eq!(says(&done), (Kind::Intent, "applied", "ok"));
}

/// A receipt of an approval is found by its digest, but for what may be right a moment later.
#[test]
fn a_receipt_is_found_again() {
    let mut world = World::updated();
    let stop = world.changes("shop", 2, Change::Stop);
    world.signed_by(&lead(), &stop).unwrap();
    world.ends("shop");
    let digest = |bytes: &[u8]| sha256(bytes).unwrap();
    let found = world.find(digest(&stop.to_bytes().unwrap())).unwrap();
    assert_eq!(says(&found), (Kind::Intent, "applied", "ok"));
    let nothing = world.changes("shop", 3, Change::Stop);
    let refused: Receipt = world.receipt(&world.signed_by(&lead(), &nothing).unwrap());
    assert_eq!(says(&refused).2, "nothing_to_do");
    let answer = world.find(digest(&nothing.to_bytes().unwrap()));
    assert_eq!(answer.unwrap_err(), "not_found");
}
