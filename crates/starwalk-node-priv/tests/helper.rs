#![cfg(test)]
//! The helper itself (contract C10 12): enrolment, the doors and their limits, the files that it reads and writes, what
//! it signs, and what it does after it stopped in the middle. The clicks are in `clicks.rs`.
//!
//! What needs root and Linux, such as peer credentials, file owners and systemd, runs on the virtual machines of the
//! lab, and not here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::{
    Meanwhile, NODE, START, World, enrol_parts, lead, old_policy, owner_key, policy, says, until,
    user,
};
use starwalk_node_priv::client::{AGENT_SOCKET, ROOT_SOCKET};
use starwalk_node_priv::load::Reading;
use starwalk_node_priv::server::{self, Timing};
use sw_docs::hcall::Direction;
use sw_docs::policy::Star;
use sw_docs::v2::click::Target;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::Click as Allowed;
use sw_docs::v2::receipt::{Kind, Receipt};
use sw_docs::v2::{Action, Step};
use sw_frame::Frame;
use sw_journal::position;
use sw_sig::{Namespace, Require, Signer, sha256, verify};
use sw_testkit::TestKey;
use sw_testkit::before::{self, App as OldApp, Before};

/// The mode bits of a file.
fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().mode() & 0o7777
}

/// The rules of [`policy`] with this version, which allow one click less with each: a bundle may only narrow.
fn rules(version: u32) -> Vec<u8> {
    let mut rules = policy();
    rules.policy_version = version;
    rules.to_bytes().unwrap()
}

fn by(key: &TestKey, namespace: Namespace, item: &[u8], flags: u8) -> Vec<u8> {
    key.sign_hardware(namespace, item, flags, 1).unwrap()
}

fn agent_door(world: &World) -> PathBuf {
    world.layout.run_dir.join(AGENT_SOCKET)
}

fn root_door(world: &World) -> PathBuf {
    world.layout.run_dir.join(ROOT_SOCKET)
}

#[test]
fn enrol_files() {
    let mut world = World::empty();
    world.start();
    let etc = world.layout.etc_dir.clone();
    let (state, agent) = (
        world.layout.state_dir.clone(),
        world.layout.agent_dir.clone(),
    );
    // Nothing is there before enrolment.
    assert_eq!(
        world.root(Verb::Key, &Hcall::default(), Vec::new()),
        Err("not_enrolled".to_owned())
    );
    let begun = world.enrol_begin(false).unwrap();
    let enrol = sw_docs::Enrol::parse(&begun[1]).unwrap();
    let tls = [enrol.public_key.blob().to_vec()];
    verify(&begun[2], &begun[1], Namespace::Csr, &tls, Require::Any).expect("proof");
    assert_eq!(enrol.node, NODE);
    assert!(agent.join("pending.pem").exists());
    assert!(!state.join("report-key").exists());

    // A file that fails writes nothing.
    let mut parts = enrol_parts(rules(1));
    parts[4] = b"format = starwalk-policy\nversion = 3\n".to_vec();
    assert_eq!(world.enrol_finish(parts), Err("bad_version".to_owned()));
    for file in ["policy", "owner", "node.conf"] {
        assert!(!etc.join(file).exists(), "{file}");
    }
    let mut parts = enrol_parts(rules(1));
    parts[1] = b"not a certificate".to_vec();
    assert_eq!(world.enrol_finish(parts), Err("bad_format".to_owned()));

    world.enrol_finish(enrol_parts(rules(1))).unwrap();
    assert_eq!(world.system.agent_starts.load(Ordering::SeqCst), 1);
    assert_eq!(world.report_key(), enrol.report_key);
    for (file, want) in [
        (etc.join("policy"), 0o644),
        (etc.join("owner"), 0o644),
        (etc.join("node.conf"), 0o644),
        (state.join("report-key"), 0o600),
        (state.join("journal"), 0o600),
        (state.join("state"), 0o600),
        (agent.join("pending.pem"), 0o600),
        (agent.join("root.pem"), 0o600),
    ] {
        assert_eq!(mode(&file), want, "{}", file.display());
    }
    assert!(!state.join("report-key.new").exists());
    let identity = fs::read_to_string(agent.join("pending.pem")).unwrap();
    assert!(identity.contains("PRIVATE KEY") && identity.contains("CERTIFICATE"));
    let report = world.report();
    assert_eq!((report.rseq, report.state.as_str()), (1, "ok"));

    // A second enrolment is refused without `replace`, and with it a new epoch begins.
    assert_eq!(world.enrol_begin(false), Err("already_enrolled".to_owned()));
    world.enrol_again().unwrap();
    let again = world.report();
    assert!(again.epoch > report.epoch);
    assert_eq!(again.rseq, 1);
}

/// C8 `enrol_verbs`: `enrol-begin` and `enrol-finish` refuse a caller that is not root, and files that break C3
/// or C4, and then write nothing.
#[test]
fn enrol_verbs() {
    let mut world = World::empty();
    world.start();
    let (etc, state) = (world.layout.etc_dir.clone(), world.layout.state_dir.clone());
    // Another user on the root door is closed with no answer, and the agent's door does not take the verbs.
    world.system.peer.fetch_add(1, Ordering::SeqCst);
    assert!(world.enrol_begin(false).is_err());
    assert!(world.enrol_finish(enrol_parts(rules(1))).is_err());
    world.system.peer.fetch_sub(1, Ordering::SeqCst);
    let begin = Hcall {
        node: Some(NODE.to_owned()),
        ..Hcall::default()
    };
    let finish = Hcall {
        owner: Some(false),
        ..Hcall::default()
    };
    for (verb, call, parts) in [
        (Verb::EnrolBegin, begin, Vec::new()),
        (Verb::EnrolFinish, finish, enrol_parts(rules(1))),
    ] {
        assert_eq!(
            world.agent(verb, &call, parts),
            Err("wrong_door".to_owned())
        );
    }
    assert!(!state.join("report-key.new").exists());

    world.enrol_begin(false).unwrap();
    let good = enrol_parts(rules(1));
    let owner = String::from_utf8(good[3].clone()).unwrap();
    let policy = String::from_utf8(good[4].clone()).unwrap();
    let software = lead().software().unwrap().to_string();
    let hardware = owner_key().hardware().unwrap().to_string();
    let broken: [(usize, String, &str); 5] = [
        // C4 3: an owner key is a hardware key, and no more keys are asked for than there are.
        (3, owner.replace(&hardware, &software), "bad_format"),
        (
            3,
            owner.replace("required = 1", "required = 2"),
            "bad_format",
        ),
        // C3: a policy for another node, a key it does not know, and a validity out of range.
        (
            4,
            policy.replace(&format!("applies_to = {NODE}"), "applies_to = web-9"),
            "wrong_node",
        ),
        (
            4,
            policy.replace("apps_max = 20", "apps_max = 20\nshell = yes"),
            "bad_format",
        ),
        (
            4,
            policy.replace("max_validity = 3600", "max_validity = 30"),
            "bad_format",
        ),
    ];
    for (part, text, code) in broken {
        assert_ne!(
            text.as_bytes(),
            good[part],
            "{code}: the change did not apply"
        );
        let mut parts = good.clone();
        parts[part] = text.into_bytes();
        assert_eq!(
            world.enrol_finish(parts),
            Err(code.to_owned()),
            "{part} {code}"
        );
        for file in ["policy", "owner", "node.conf"] {
            assert!(!etc.join(file).exists(), "{file}");
        }
        assert!(!state.join("report-key").exists());
    }
    world.enrol_finish(good).unwrap();
    assert!(state.join("report-key").exists());
}

/// Run again after a crash once the new key was in place, enrolment finishes, and the identity
/// holds one certificate.
#[test]
fn enrol_finish_again_after_a_crash() {
    let mut world = World::enrolled();
    // As a crash just before the last step leaves it: the new key still waiting beside the old.
    let key = fs::read(world.layout.state_dir.join("report-key")).unwrap();
    let new = world.layout.state_dir.join("report-key.new");
    fs::write(&new, &key).unwrap();
    fs::set_permissions(&new, fs::Permissions::from_mode(0o600)).unwrap();
    world.restart();
    world.enrol_finish(enrol_parts(rules(2))).unwrap();
    let identity = fs::read_to_string(world.layout.agent_dir.join("pending.pem")).unwrap();
    assert_eq!(identity.matches("BEGIN CERTIFICATE").count(), 1);
    assert!(!new.exists());
    assert_eq!(world.report().state, "ok");
}

/// Rules that root changes while the enrolment ends are not lost: the next look takes them (C10 5 rule 5). Whoever
/// comes first after setup, such as `swh software-keys on`, is told that they are in force.
#[test]
fn rules_changed_while_the_enrolment_ends() {
    let mut world = World::empty();
    world.start();
    world.enrol_begin(false).unwrap();
    let parts = enrol_parts(rules(1));
    let file = world.layout.etc_dir.join("policy");
    *world.system.meanwhile.lock().unwrap() = Some(Meanwhile {
        file: file.clone(),
        holds: parts[4].clone(),
        new: rules(2),
    });
    world.enrol_finish(parts).unwrap();
    assert!(world.system.meanwhile.lock().unwrap().is_none());
    assert_eq!(fs::read(&file).unwrap(), rules(2));
    world
        .root(Verb::Reload, &Hcall::default(), Vec::new())
        .unwrap();
    assert_eq!(world.report().policy_version, 2);
}

/// Every receipt the helper writes has `epoch` and `rseq` at lines 4 and 5, whatever it is about.
#[test]
fn receipt_lines() {
    let mut world = World::updated();
    world.press(Action::Stop, "shop").unwrap();
    world.ends("shop");
    world.press(Action::Lock, "").unwrap();
    world.act(Action::Unlock, Target::Server).unwrap();
    let mut narrow = policy();
    narrow.policy_version = 3;
    narrow.environments[0].clicks = vec![Allowed::Stop];
    let installed = world.bundle(&narrow.to_bytes().unwrap(), &owner_key());
    assert_eq!(installed.code, "ok");
    let journal = world.journal();
    let mut kinds = BTreeSet::new();
    for (number, receipt) in (1..).zip(&journal) {
        assert_eq!(position::read(receipt).unwrap().rseq, number);
        let lines: Vec<&str> = std::str::from_utf8(receipt).unwrap().lines().collect();
        assert!(lines[3].starts_with("epoch = ") && lines[4].starts_with("rseq = "));
        if let Ok(receipt) = Receipt::parse(receipt) {
            kinds.insert(receipt.kind.as_str());
        }
    }
    assert_eq!(kinds, BTreeSet::from(["bundle", "click", "local"]));
}

/// A server whose clock is not synchronised says so in its report. It still takes a click, which has its time checked
/// against that clock (C2 9.3): somebody who wants to stop an app can.
#[test]
fn clock_not_synchronised() {
    let mut world = World::updated();
    world.system.synced.store(false, Ordering::SeqCst);
    world.restart();
    assert!(!world.report().clock_synced);
    let mut late = world.click(Action::Restart, "shop");
    late.created -= 121;
    assert_eq!(world.send(&late).unwrap_err(), "expired");
    world.press(Action::Stop, "shop").unwrap();
    world.ends("shop");
    assert!(!world.ground.is_up("shop"));
}

#[test]
fn policy_file() {
    let mut world = World::enrolled();
    let path = world.layout.etc_dir.join("policy");
    let good = fs::read(&path).unwrap();
    // A hand edit: a receipt of kind `local`, and the report says so.
    fs::write(&path, rules(3)).unwrap();
    let report = world.report();
    assert_eq!(
        (report.policy_version, report.policy_source.as_str()),
        (3, "local")
    );
    assert_eq!(report.rseq, 2);
    // Writable by others: the last good copy stays in force.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    fs::write(&path, &good).unwrap();
    let report = world.report();
    assert_eq!(
        (report.state.as_str(), report.policy_version),
        ("policy_invalid", 3)
    );
    // A link in place of the file is not followed.
    fs::remove_file(&path).unwrap();
    let elsewhere = world.base.join("elsewhere");
    fs::write(&elsewhere, &good).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
    world.restart();
    let report = world.report();
    assert_eq!(
        (report.state.as_str(), report.policy_version),
        ("policy_invalid", 3)
    );
}

#[test]
fn bundle_install() {
    let mut world = World::enrolled();
    let bundle = rules(5);
    let receipt = world.bundle(&bundle, &owner_key());
    assert_eq!(says(&receipt), (Kind::Bundle, "installed", "ok"));
    assert_eq!(receipt.policy_version, 5);
    let (etc, state) = (&world.layout.etc_dir, &world.layout.state_dir);
    assert_eq!(fs::read(etc.join("policy")).unwrap(), bundle);
    assert_eq!(fs::read(state.join("policy.last-good")).unwrap(), bundle);
    assert_eq!(fs::read(state.join("policy.prev")).unwrap(), rules(2));
    assert_eq!(world.state().bundle.map(|b| b.0), Some(5));
    assert_eq!(world.report().policy_source, "bundle");
    // Older, and not signed by an owner.
    assert_eq!(world.bundle(&rules(4), &owner_key()).code, "old_version");
    assert_eq!(world.bundle(&rules(6), &lead()).code, "unknown_signer");
    world.restart();
    assert_eq!(world.report().policy_version, 5);
}

/// The same bundle twice is answered with the receipt written the first time.
#[test]
fn bundle_duplicate() {
    let world = World::enrolled();
    let bundle = rules(5);
    let signature = || vec![by(&owner_key(), Namespace::Policy, &bundle, 0x01)];
    let first = world.decide("bundle", &bundle, signature()).unwrap();
    let second = world.decide("bundle", &bundle, signature()).unwrap();
    assert_eq!(first, second);
    assert_eq!(world.report().rseq, 2);
}

/// C10 4.2: what was refused for its signatures is decided again when it comes again. What was refused for what it
/// says is answered with the receipt already written.
#[test]
fn refusals_that_may_pass_are_decided_again() {
    let mut world = World::enrolled();
    let bundle = rules(5);
    let digest = sha256(&bundle).unwrap();
    assert_eq!(world.bundle(&bundle, &lead()).code, "unknown_signer");
    assert_eq!(world.find(digest), Err("not_found".to_owned()));
    assert_eq!(world.bundle(&bundle, &owner_key()).result, "installed");
    let stale = rules(4);
    let refused = world.bundle(&stale, &owner_key());
    assert_eq!(refused.code, "old_version");
    let stale = sha256(&stale).unwrap();
    assert_eq!(world.find(stale).unwrap(), refused);
    // The same index after a restart, which reads it from the journal.
    world.restart();
    assert_eq!(world.find(digest).unwrap().result, "installed");
    assert_eq!(world.find(stale).unwrap(), refused);
}

/// While an action runs that takes as long as it likes, a report is answered within 5 seconds, and so are the other
/// questions, another app's click and root's.
#[test]
fn helper_reader_path() {
    let mut world = World::updated();
    let before = world.report().rseq;
    world.ground.shut(Step::Start);
    world.press(Action::Restart, "shop").unwrap();
    world.waits_at_the_gate();
    let started = Instant::now();
    let report = world.report();
    assert_eq!((report.rseq, report.apps.len()), (before, 3));
    assert!(world.reported("shop").doing.is_some());
    assert_eq!(
        world.find([0; 32]).unwrap_err(),
        "not_found",
        "a look at the journal"
    );
    assert_eq!(world.journal().len(), before as usize);
    let locked = world.act(Action::Lock, Target::Server).unwrap();
    assert_eq!(says(&locked), (Kind::Local, "applied", "ok"));
    assert!(started.elapsed() < Duration::from_secs(5));
    world.ground.open();
    world.ends("shop");
}

/// The helper stops with an action running: nothing is done twice, the receipt that it owed is written once, and an
/// app that 0.1.0 left in the middle gets its own. Every step of every click is in `clicks.rs`.
#[test]
fn helper_crash() {
    let mut world = World::before(&[
        OldApp {
            name: "blog",
            number: 1,
            ended: false,
        },
        OldApp::running("shop", 2),
    ]);
    world.write_policy(&policy());
    world.start();
    world.ends("blog");
    world.ground.shut(Step::Check);
    let click = world.click(Action::Restart, "shop");
    world.send(&click).unwrap();
    world.waits_at_the_gate();
    let before = world.journal();
    world.stop();
    world.ground.open();
    until("the worker did not end", || {
        world.ground.waiting.load(Ordering::SeqCst) == 0
    });
    world.ground.asked();
    world.start();
    world.ends("shop");
    let after = world.journal();
    assert_eq!(after[..before.len()], before);
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(
        says(&world.newest()),
        (Kind::Click, "rolled_back", "interrupted")
    );
    assert_eq!(world.ground.asked(), ["back shop stopped=false"]);
    // The click that was cut off is spent, and a third start owes nothing.
    assert_eq!(world.send(&click).unwrap_err(), "replayed");
    world.restart();
    assert_eq!(world.journal(), after);
    assert_eq!(world.ground.asked(), Vec::<String>::new());
}

/// C10 6.4: a refusal is not what an install ended with. A bundle refused as older, and recorded as the bundle last
/// accepted, as if the helper had stopped between saving the state and its receipt.
#[test]
fn recovery_counts_no_refusal() {
    let mut world = World::enrolled();
    world.bundle(&rules(5), &owner_key());
    let older = rules(4);
    assert_eq!(world.bundle(&older, &owner_key()).code, "old_version");
    let before = world.report().rseq;
    world.stop();
    let mut state = world.state();
    state.bundle = Some((5, sha256(&older).unwrap()));
    let file = world.layout.state_dir.join("state");
    fs::write(file, state.to_bytes().unwrap()).unwrap();
    world.start();
    // Its receipt was owed: the policy in place is another, so it says `interrupted`.
    assert_eq!(world.report().rseq, before + 1);
    let found = world.find(sha256(&older).unwrap()).unwrap();
    assert_eq!(found.code, "interrupted");
}

/// 0.1.0 left an open record whose receipt is in an earlier epoch: the server was enrolled again in between. It is not
/// taken for interrupted.
#[test]
fn recovery_reads_every_epoch() {
    let shop = OldApp {
        ended: false,
        ..OldApp::running("shop", 1)
    };
    let mut world = World::before(&[shop]);
    let rules = old_policy().to_bytes().unwrap();
    let earlier = Before {
        node: NODE,
        time: START,
        policy: &rules,
        signer: ("admin-lead", &lead()),
        apps: &[OldApp::running("shop", 1)],
    };
    let key = before::report_key(&world.layout.state_dir).unwrap();
    let (_, mut journal) = earlier.files(world.old_epoch() - 60, &key).unwrap();
    let file = world.layout.state_dir.join("journal");
    journal.extend(fs::read(&file).unwrap());
    fs::write(&file, &journal).unwrap();
    world.start();
    assert_eq!(fs::read(&file).unwrap(), journal, "no second receipt");
    let shop = world.app("shop");
    assert_eq!((shop.generation, shop.open), (1, None));
    let back = |asked: &String| asked.starts_with("back");
    assert!(!world.ground.asked().iter().any(back));
}

/// The loss rows of C10 6.4 with real files, a torn journal, and ports and users that stay the same across a restart.
/// A lost app file is in `clicks.rs`.
#[test]
fn helper_files() {
    let mut world = World::updated();
    let shop = world.app("shop");
    assert_eq!(shop.user, user("shop"));
    let first = world.report();

    // A torn end of the journal is cut off.
    world.stop();
    let journal = world.layout.state_dir.join("journal");
    let whole = fs::read(&journal).unwrap();
    fs::write(&journal, [whole.clone(), vec![0x21, 0x02, 0, 0]].concat()).unwrap();
    world.start();
    assert_eq!(fs::read(&journal).unwrap(), whole);
    assert_eq!(world.report().epoch, first.epoch);
    assert_eq!(world.app("shop"), shop);
    assert_eq!(world.reported("shop").ports, {
        let shop = first.apps.iter().find(|app| app.name == "shop");
        shop.unwrap().ports.clone()
    });

    // A damaged journal: a new epoch that says so, the damaged file put aside.
    world.stop();
    fs::write(&journal, b"not a journal at all").unwrap();
    world.system.now.store(START + 100, Ordering::SeqCst);
    world.start();
    let report = world.report();
    assert!(report.epoch > first.epoch);
    assert_eq!(report.rseq, 1);
    assert!(world.layout.state_dir.join("journal.damaged").exists());
    assert_eq!(world.newest().code, "journal_reset");

    // A damaged state: quarantine and the lock, and the apps are known from their own files.
    world.stop();
    let state = world.layout.state_dir.join("state");
    fs::write(&state, b"format = x\n").unwrap();
    world.start();
    let report = world.report();
    assert_eq!(
        (report.state.as_str(), report.apps.len()),
        ("quarantine", 3)
    );
    assert_eq!(world.press(Action::Stop, "shop").unwrap_err(), "locked");

    // Both lost.
    world.stop();
    fs::remove_file(&state).unwrap();
    fs::remove_file(&journal).unwrap();
    world.system.now.store(START + 200, Ordering::SeqCst);
    world.start();
    let report = world.report();
    assert_eq!((report.state.as_str(), report.rseq), ("quarantine", 1));
    assert_eq!(world.app("shop").user, shop.user);

    // A second helper cannot take the lock.
    let listen = |name: &str| UnixListener::bind(world.base.join(name)).unwrap();
    assert!(server::serve(world.options(), listen("a"), listen("b")).is_err());
    // Nor does a helper start on a folder that anyone but its owner can read or write.
    let state = world.layout.state_dir.clone();
    world.stop();
    let listen = |name: &str| UnixListener::bind(world.base.join(name)).unwrap();
    for mode in [0o755, 0o750, 0o701, 0o777] {
        fs::set_permissions(&state, fs::Permissions::from_mode(mode)).unwrap();
        let agent = listen(&format!("c{mode:o}"));
        let root = listen(&format!("d{mode:o}"));
        assert!(
            server::serve(world.options(), agent, root).is_err(),
            "{mode:o}"
        );
    }
}

/// Every verb on each door, the wrong door, a caller of the wrong user, a second request before the answer.
#[test]
fn helper_doors() {
    let world = World::enrolled();
    let (agent, root) = (agent_door(&world), root_door(&world));
    let code = |door: &Path, table: &sw_frame::Table, verb: Verb| {
        let mut stream = UnixStream::connect(door).unwrap();
        // The smallest frame there is: a call that says nothing.
        let call = b"format = starwalk-hcall\nversion = 2\n".to_vec();
        let request = Frame::new(verb.type_byte(), vec![call]);
        stream.write_all(&request.to_bytes().unwrap()).unwrap();
        let answer = sw_frame::read_frame(&mut stream, table).unwrap();
        let text = String::from_utf8_lossy(&answer.parts[0]).into_owned();
        text.contains("wrong_door")
    };
    for byte in 0..=u8::MAX {
        let Some(verb) = Verb::from_type(byte) else {
            continue;
        };
        let Some(table) = sw_frame::v2::answers(byte) else {
            continue;
        };
        if verb == Verb::Rules || byte == 0x21 {
            continue;
        }
        let of_the_agent = byte < 0x10;
        assert_eq!(code(&agent, &table, verb), !of_the_agent, "{verb:?}");
        assert_eq!(code(&root, &table, verb), of_the_agent, "{verb:?}");
    }
    // A call with a key the verb does not take.
    let extra = Hcall {
        owner: Some(true),
        ..Hcall::default()
    };
    assert!(extra.to_bytes(Verb::Key, Direction::Request).is_err());
    let key = Verb::Key.type_byte();
    let answer = |call: &[u8]| {
        let mut stream = UnixStream::connect(&root).unwrap();
        let request = Frame::new(key, vec![call.to_vec()]).to_bytes().unwrap();
        stream.write_all(&request).unwrap();
        let answers = sw_frame::v2::answers(key).unwrap();
        let answer = sw_frame::read_frame(&mut stream, &answers).unwrap();
        String::from_utf8_lossy(&answer.parts[0]).into_owned()
    };
    let more = answer(b"format = starwalk-hcall\nversion = 2\nowner = yes\n");
    assert!(more.contains("bad_format"), "{more}");
    // The version of 0.1.0, and one to come.
    for version in [1, 3] {
        let call = format!("format = starwalk-hcall\nversion = {version}\n");
        let other = answer(call.as_bytes());
        assert!(other.contains("bad_version"), "{other}");
    }
    // A second request before the answer closes the connection.
    let mut stream = UnixStream::connect(&root).unwrap();
    let call = Hcall::default().to_bytes(Verb::Key, Direction::Request);
    let request = Frame::new(key, vec![call.unwrap()]).to_bytes().unwrap();
    stream
        .write_all(&[request.clone(), request].concat())
        .unwrap();
    let mut got = Vec::new();
    // Linux resets a connection that is closed with bytes still unread. Both are closed.
    let _ = stream.read_to_end(&mut got);
    assert!(got.is_empty());
    // A caller of the wrong user is closed with no answer.
    world.system.peer.fetch_add(1, Ordering::SeqCst);
    for door in [&agent, &root] {
        let mut stream = UnixStream::connect(door).unwrap();
        let mut got = Vec::new();
        let _ = stream.read_to_end(&mut got);
        assert!(got.is_empty());
    }
}

#[test]
fn helper_limits() {
    let mut world = World::empty();
    world.timing = Timing {
        quiet: Duration::from_millis(2000),
        body: Duration::from_millis(500),
        ..Timing::default()
    };
    world.start();
    world.enrol(&rules(1)).unwrap();
    let (agent, root) = (agent_door(&world), root_door(&world));
    let report = Verb::Report.type_byte();
    // The ninth connection on the agent door, the third on the root door.
    for (socket, most) in [(&agent, 8), (&root, 2)] {
        let held: Vec<UnixStream> = (0..most)
            .map(|_| UnixStream::connect(socket).unwrap())
            .collect();
        std::thread::sleep(Duration::from_millis(100));
        let mut extra = UnixStream::connect(socket).unwrap();
        // macOS refuses to set a timeout once the other end has closed, which it may have.
        if let Err(error) = extra.set_read_timeout(Some(Duration::from_millis(300))) {
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
        let mut got = Vec::new();
        assert!(extra.read_to_end(&mut got).is_ok(), "another is closed");
        assert!(got.is_empty());
        drop(held);
        std::thread::sleep(Duration::from_millis(2200));
    }
    // A quiet connection is closed, and so is one whose body stalls.
    for header in [&[][..], &[report, 1, 0, 0, 0, 40]] {
        let mut stream = UnixStream::connect(&agent).unwrap();
        stream.write_all(header).unwrap();
        let started = Instant::now();
        let mut got = Vec::new();
        let _ = stream.read_to_end(&mut got);
        assert!(got.is_empty());
        assert!(started.elapsed() < Duration::from_secs(5));
    }
    // A body that trickles in is cut off at its deadline, not only when it stops.
    let mut stream = UnixStream::connect(&agent).unwrap();
    stream.write_all(&[report, 1, 0, 0, 0, 200]).unwrap();
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(5) && stream.write_all(b"f").is_ok() {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(started.elapsed() < Duration::from_secs(3), "still open");
    // Over the size of a verb.
    let mut stream = UnixStream::connect(&agent).unwrap();
    stream.write_all(&[report, 1, 0, 1, 0, 0]).unwrap();
    let answers = sw_frame::v2::answers(report).unwrap();
    let answer = sw_frame::read_frame(&mut stream, &answers).unwrap();
    assert!(String::from_utf8_lossy(&answer.parts[0]).contains("too_large"));
    // The rates: 40 reports, 60 looks and 60 decisions a minute, 30 calls on the root door.
    for _ in 0..40 {
        world.report();
    }
    let call = Hcall {
        cert_expires: Some(START),
        ..Hcall::default()
    };
    assert_eq!(
        world.agent(Verb::Report, &call, Vec::new()),
        Err("busy".to_owned())
    );
    for _ in 0..60 {
        assert_eq!(world.find([0; 32]), Err("not_found".to_owned()));
    }
    assert_eq!(world.find([0; 32]), Err("busy".to_owned()));
    for _ in 0..60 {
        assert!(world.decide("bundle", b"x", vec![b"y".to_vec()]).is_ok());
    }
    assert_eq!(
        world.decide("bundle", b"x", vec![b"y".to_vec()]),
        Err("busy".to_owned())
    );
    // The enrolment used 2 calls of the 30 on the root door.
    for _ in 0..28 {
        world
            .root(Verb::Key, &Hcall::default(), Vec::new())
            .unwrap();
    }
    assert_eq!(
        world.root(Verb::Key, &Hcall::default(), Vec::new()),
        Err("busy".to_owned())
    );
}

/// Only the helper signs: the report key is in a folder and file that only root reads, and the
/// agent's folder never holds it.
#[test]
fn signing() {
    let world = World::enrolled();
    let key = world.layout.state_dir.join("report-key");
    assert_eq!(mode(&key), 0o600);
    let key = fs::read_to_string(key).unwrap();
    let seed = key.lines().find_map(|l| l.strip_prefix("seed = ")).unwrap();
    let mut files = 0;
    for entry in fs::read_dir(&world.layout.agent_dir).unwrap() {
        let text = fs::read(entry.unwrap().path()).unwrap();
        assert!(!String::from_utf8_lossy(&text).contains(seed));
        files += 1;
    }
    assert!(files > 0);
    // Signed by that key, which `report` checks.
    assert_eq!(world.report().node, NODE);
}

/// The helper's answers to one item after another. It is started again before a rate is reached.
struct Table {
    world: World,
    decisions: u32,
    codes: Vec<String>,
}

impl Table {
    fn refuse(&mut self, kind: &str, item: &[u8], signatures: Vec<Vec<u8>>, what: &str) {
        if self.decisions == 50 {
            self.world.restart();
            self.decisions = 0;
        }
        self.decisions += 1;
        let answer = self.world.decide(kind, item, signatures).unwrap();
        let receipt = self.world.receipt(&answer);
        assert_eq!(receipt.result, "refused", "{what}");
        println!("{kind:7} {:20} {what}", receipt.code);
        self.codes.push(format!("{kind} {}", receipt.code));
    }
}

fn one_byte_changed(mut signature: Vec<u8>) -> Vec<u8> {
    signature[150] = if signature[150] == b'A' { b'B' } else { b'A' };
    signature
}

/// Every refusal of a bundle (C4 5), made through the real helper, and those of an approval as far as this build
/// reads one: the size, the signatures and the version (C2 5 steps 1 to 3).
#[test]
fn every_refusal_through_the_helper() {
    let mut table = Table {
        world: World::enrolled(),
        decisions: 0,
        codes: Vec::new(),
    };
    let (owner, lead) = (owner_key(), lead());
    let stranger = TestKey::new(99).unwrap();
    let intent = |key: &TestKey, item: &[u8], flags| vec![by(key, Namespace::Intent, item, flags)];
    let item = b"format = starwalk-intent\nversion = 1\n".to_vec();
    let oversize = vec![b'x'; sw_policy::v2::approval::MAX_BYTES + 1];
    table.refuse("intent", &oversize, intent(&lead, &oversize, 1), "too long");
    let broken = one_byte_changed(by(&lead, Namespace::Intent, &item, 1));
    table.refuse("intent", &item, vec![broken], "a changed signature");
    table.refuse("intent", &item, intent(&stranger, &item, 1), "a stranger");
    table.refuse("intent", &item, intent(&lead, &item, 0), "no touch");
    let software = lead.sign_software(Namespace::Intent, &item).unwrap();
    table.refuse("intent", &item, vec![software], "a software key");
    table.refuse("intent", &item, intent(&lead, &item, 1), "well signed");

    let policy_by =
        |key: &TestKey, item: &[u8], flags| vec![by(key, Namespace::Policy, item, flags)];
    let bundle = rules(3);
    let big = vec![b'x'; 131_073];
    table.refuse("bundle", &big, policy_by(&owner, &big, 1), "too long");
    let broken = one_byte_changed(by(&owner, Namespace::Policy, &bundle, 1));
    table.refuse("bundle", &bundle, vec![broken], "a changed signature");
    table.refuse("bundle", &bundle, policy_by(&lead, &bundle, 1), "no owner");
    table.refuse("bundle", &bundle, policy_by(&owner, &bundle, 0), "no touch");
    let changed = |from: &str, to: &str| {
        let text = String::from_utf8(rules(3)).unwrap();
        let new = text.replacen(from, to, 1);
        assert_ne!(new, text, "{from}: the change did not apply");
        new.into_bytes()
    };
    let spaced = changed("policy_version = 3", "policy_version =  3");
    table.refuse("bundle", &spaced, policy_by(&owner, &spaced, 1), "a space");
    let next = changed("\nversion = 2", "\nversion = 3");
    table.refuse("bundle", &next, policy_by(&owner, &next, 1), "version 3");
    let mut other = policy();
    other.policy_version = 3;
    other.applies_to = Star::Only(vec!["app-2".to_owned()]);
    let other = other.to_bytes().unwrap();
    table.refuse("bundle", &other, policy_by(&owner, &other, 1), "another's");
    let old = rules(1);
    table.refuse("bundle", &old, policy_by(&owner, &old, 1), "older");
    let mut wider = policy();
    wider.policy_version = 4;
    wider.power_software_keys = true;
    let wider = wider.to_bytes().unwrap();
    table.refuse("bundle", &wider, policy_by(&owner, &wider, 1), "a power");

    let got: BTreeSet<&str> = table.codes.iter().map(String::as_str).collect();
    let want = [
        "bundle bad_format",
        "bundle bad_signature",
        "bundle bad_version",
        "bundle not_enough_signers",
        "bundle old_version",
        "bundle power_widened",
        "bundle too_large",
        "bundle unknown_signer",
        "bundle wrong_node",
        "intent bad_signature",
        "intent bad_version",
        "intent key_type_denied",
        "intent too_large",
        "intent unknown_signer",
    ];
    assert_eq!(got, BTreeSet::from(want));
    assert_eq!(table.world.report().policy_version, 2);
}

/// `reload` says what happened (C10 4.2 and 5 rule 5): a changed file gives a receipt, the same file nothing, and a
/// file that cannot be used the reason and no receipt, also when a report has seen it first.
#[test]
fn reload_invalid() {
    let world = World::enrolled();
    let path = world.layout.etc_dir.join("policy");
    let reload = || {
        let parts = world
            .root(Verb::Reload, &Hcall::default(), Vec::new())
            .unwrap();
        let call = Hcall::parse(&parts[0], Verb::Reload, Direction::Answer).unwrap();
        (call.invalid, parts.len())
    };
    assert_eq!(reload(), (None, 1));
    let second = String::from_utf8(rules(3)).unwrap();
    fs::write(&path, &second).unwrap();
    assert_eq!(reload(), (None, 3));
    assert_eq!(reload(), (None, 1));
    let before = world.report();

    let comment = second.replacen("max_validity", "# a note\nmax_validity", 1);
    fs::write(&path, &comment).unwrap();
    let report = world.report();
    assert_eq!(
        (report.state.as_str(), report.policy_version),
        ("policy_invalid", 3)
    );
    assert_eq!(
        report.rseq, before.rseq,
        "a file that changes nothing gives no receipt"
    );
    let (why, parts) = reload();
    assert_eq!(parts, 1);
    assert!(
        why.as_deref()
            .is_some_and(|w| w.starts_with("line 5: a comment")),
        "{why:?}"
    );
    // Asked again, it says so again.
    assert!(reload().0.is_some());

    // The file from before: the rules in force never changed, so there is nothing to record.
    fs::write(&path, &second).unwrap();
    assert_eq!(reload(), (None, 1));
    let after = world.report();
    assert_eq!((after.state.as_str(), after.rseq), ("ok", before.rseq));
}

/// The state, the journal and the policy that the helper of 0.1.0 wrote itself, which was killed in the middle of a
/// third app's first deploy. The helper of today moves them: what ended stays ended, and what was cut off gets its
/// receipt, once (C9 10.5, C10 6.4). The report key was not kept, so the server has another, and that changes nothing
/// here: whoever reads the journal checks the signatures, and the helper does not.
#[test]
fn a_real_state_is_moved_with_its_journal() {
    let mut world = World::empty();
    let state_dir = world.layout.state_dir.clone();
    let write = |path: PathBuf, bytes: &[u8], mode: u32| {
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let journal = include_bytes!("of-0.1.0/journal");
    write(
        state_dir.join("state"),
        include_bytes!("of-0.1.0/state"),
        0o600,
    );
    write(state_dir.join("journal"), journal, 0o600);
    let signer = Signer::from_seed(&[42; 32]).unwrap();
    let key = sw_docs::NodeKey::new(signer.public().clone(), [42; 32]);
    let key = key.unwrap().to_bytes().unwrap();
    write(state_dir.join("report-key"), key.expose(), 0o600);
    let parts = enrol_parts(include_bytes!("of-0.1.0/policy").to_vec());
    for (name, part) in [("node.conf", 0), ("owner", 3), ("policy", 4)] {
        write(world.layout.etc_dir.join(name), &parts[part], 0o644);
    }
    world.start();
    world.ends("wiki");

    assert_eq!(fs::read(state_dir.join("state.0.1.0")).unwrap(), {
        include_bytes!("of-0.1.0/state")
    });
    let blog = world.app("blog");
    assert_eq!((blog.removed, blog.open), (Some(START), None));
    let shop = world.app("shop");
    assert_eq!((shop.generation, shop.open, shop.removed), (1, None, None));
    let written = fs::read(state_dir.join("journal")).unwrap();
    assert_eq!(&written[..journal.len()], journal);
    let all = world.journal();
    assert_eq!(all.len(), 5);
    let last = Receipt::parse(&all[4]).unwrap();
    assert_eq!(says(&last), (Kind::Intent, "failed", "interrupted"));
    assert_eq!(last.target, Target::App("wiki".to_owned()));
    assert_eq!(
        last.reference.as_deref(),
        Some("7k2f9qxm4a8b6c3d5e1g0h2004")
    );
    assert_eq!(last.prev, sha256(&all[3]).unwrap());
    let report = world.report();
    assert_eq!((report.rseq, report.state.as_str()), (5, "ok"));
    // Neither ever ran, so there is no unit (C10 6.1). The report has them with their numbers, for whoever adds them again.
    let apps = report.apps.iter();
    let apps: Vec<_> = apps
        .map(|app| (app.name.as_str(), app.generation, app.containers.len()))
        .collect();
    assert_eq!(
        apps,
        [("shop", 1, 0), ("wiki", world.app("wiki").generation, 0)]
    );
    world.restart();
    assert_eq!(world.journal(), all);
}

/// The test kit writes a server of 0.1.0 in the form of the real files: the same keys in the same order, in the state
/// and in each kind of receipt.
#[test]
fn the_made_up_server_of_0_1_0_is_like_the_real_one() {
    let keys = |bytes: &[u8]| -> Vec<String> {
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        let word = |line: &str| line.split([' ', ']']).next().unwrap_or_default().to_owned();
        text.trim_end().lines().map(word).collect()
    };
    let receipts = |journal: &[u8]| -> Vec<Vec<u8>> {
        let scanned = sw_journal::journal::scan(journal).unwrap();
        let entries = scanned.entries.iter();
        entries
            .map(|entry| {
                let parts = &journal[usize::try_from(entry.offset).unwrap()..];
                let start = parts.windows(9).position(|w| w == b"format = ").unwrap();
                let end = parts.windows(5).position(|w| w == b"-----").unwrap();
                parts[start..end].to_vec()
            })
            .collect()
    };
    let world = World::before(&[
        OldApp::running("shop", 1),
        OldApp {
            name: "wiki",
            number: 2,
            ended: false,
        },
    ]);
    let read = |name: &str| fs::read(world.layout.state_dir.join(name)).unwrap();
    // A section of the state, from its first line to the next empty one.
    let section = |state: &[u8], head: &str| -> Vec<String> {
        let text = String::from_utf8(state.to_vec()).unwrap();
        let from = text.find(head).unwrap();
        let part = text[from..].split("\n\n").next().unwrap();
        keys(part.as_bytes())
    };
    let (real, made) = (include_bytes!("of-0.1.0/state").to_vec(), read("state"));
    for head in ["format", "[app shop]", "[app wiki]", "[seen "] {
        assert_eq!(section(&real, head), section(&made, head), "{head}");
    }
    let (real, made) = (
        receipts(include_bytes!("of-0.1.0/journal")),
        receipts(&read("journal")),
    );
    assert_eq!(keys(&real[0]), keys(&made[0]));
    // The real one was signed by two people.
    let one = |receipt: &[u8]| -> Vec<String> {
        let text = String::from_utf8(receipt.to_vec()).unwrap();
        keys(text.split("[signature 2]").next().unwrap().as_bytes())
    };
    assert_eq!(one(&real[1]), one(&made[1]));
    assert_eq!(old_policy().policy_version, 1);
}

/// C6 6: the load in a report is the average since the report before, and 0 where there is nothing to compare with.
#[test]
fn the_load_in_a_report() {
    let mut world = World::updated();
    let [app, other, _] = common::APPS;
    let start = Instant::now();
    let count = |world: &World, group: &str, cpu_usec: u64, seconds: u64| {
        let reading = Reading {
            group: group.to_owned(),
            cpu_usec,
            memory: 300 << 20,
            at: start + Duration::from_secs(seconds),
        };
        let mut loads = world.ground.loads.lock().unwrap();
        loads.insert(app.to_owned(), reading);
    };
    let said = |world: &World, app: &str| {
        let container = world.reported(app).containers[0].clone();
        (container.cpu_millis, container.memory_mb)
    };
    count(&world, "a", 5_000_000, 0);
    assert_eq!(said(&world, app), (0, 300), "the first report");
    count(&world, "a", 6_000_000, 2);
    assert_eq!(said(&world, app), (500, 300));
    // From that report on, and not from the first one.
    count(&world, "a", 26_000_000, 12);
    assert_eq!(said(&world, app), (2000, 300));
    assert_eq!(said(&world, other), (0, 0));
    // Another run of the container counts from zero again.
    count(&world, "b", 90_000_000, 22);
    assert_eq!(said(&world, app), (0, 300));
    world
        .act(Action::Stop, Target::App(app.to_owned()))
        .unwrap();
    assert_eq!(said(&world, app), (0, 0));
    // A helper that starts has no report before to compare with.
    world
        .act(Action::Start, Target::App(app.to_owned()))
        .unwrap();
    count(&world, "b", 95_000_000, 32);
    world.restart();
    assert_eq!(said(&world, app), (0, 300));
}
