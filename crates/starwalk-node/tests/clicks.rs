#![cfg(test)]
//! Clicks, work and questions in version 2 of the protocol (C5), on a server that had 0.1.0 and two apps before.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::sync::Mutex;
use std::time::{Duration, Instant};

use common::{
    DELIVERY, Node, RECEIVED, SOON, ack, bye, click, intent, key, parts, policy, press, read,
    receipt, refused, send, signatures, signed_work, stored, welcome, work,
};
use sw_docs::v2::approval::{Change, List};
use sw_docs::v2::click::Click;
use sw_docs::v2::hcall::Verb;
use sw_docs::v2::policy::Click as Allowed;
use sw_docs::v2::receipt::{Kind as About, Receipt};
use sw_docs::v2::report::Report;
use sw_docs::v2::wire::{Parts, Read, ReadKind};
use sw_docs::v2::{Action, State};
use sw_docs::wire::{Bye, WorkKind, WorkStatus};
use sw_frame::Kind;
use sw_sig::{Namespace, sha256};
use sw_testkit::horizon::Came;

/// The start of a session, a report of version 2, and an older Horizon on the other side.
#[test]
fn a_session_of_version_2() {
    let mut node = Node::updated();
    node.start_agent();
    // An older Horizon says that it does not know this version. The agent tries again, as after any lost connection.
    let (mut session, hello) = node.session();
    assert_eq!(hello.protocols, [2]);
    let bye_document = Bye {
        code: "bad_version".to_owned(),
    };
    send(&mut session, Kind::Bye, bye_document.to_bytes().unwrap());
    let (mut session, _) = node.session();
    welcome(&mut session, 1);
    assert_eq!(bye(&mut session), "bad_version");

    let (mut session, hello) = node.welcomed();
    // Everything that 0.1.0 wrote comes as it was, and then what the helper of today wrote.
    let mut versions = Vec::new();
    let report = loop {
        match session.next(SOON).unwrap() {
            Came::Frame(frame) if frame.ftype == Kind::Receipt.byte() => {
                versions.push(Receipt::parse(&frame.parts[0]).is_ok());
            }
            Came::Frame(frame) => break frame,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(versions.len(), hello.rseq as usize);
    assert!(versions.is_sorted() && !versions[0], "{versions:?}");
    assert_eq!(report.ftype, Kind::Report.byte());
    let report = Report::parse(&report.parts[0]).unwrap();
    let apps: Vec<_> = report
        .apps
        .iter()
        .map(|app| (app.name.as_str(), app.state))
        .collect();
    assert_eq!(apps, [("blog", State::Running), ("shop", State::Running)]);

    // A question in the words of version 1.
    let old = sw_docs::wire::Read {
        id: DELIVERY.to_owned(),
        logs: false,
        app: None,
        lines: None,
        since: None,
    };
    send(&mut session, Kind::Read, old.to_bytes().unwrap());
    assert_eq!(bye(&mut session), "bad_version");
    // A click before the welcome.
    let (mut session, _) = node.session();
    let early = click(1, Action::Stop, "shop");
    send(&mut session, Kind::Click, early.to_bytes().unwrap());
    assert_eq!(bye(&mut session), "bad_format");
    assert!(node.ground.did.lock().unwrap().is_empty());
}

#[test]
fn a_click_is_answered_and_its_receipt_follows() {
    let mut node = Node::updated();
    let mut session = node.connected();
    let stop = click(1, Action::Stop, "shop");
    assert_eq!(press(&mut session, &stop), RECEIVED);
    let done = receipt(&mut session);
    assert_eq!((done.kind, done.result.as_str()), (About::Click, "applied"));
    assert_eq!(done.digest, sha256(&stop.to_bytes().unwrap()).unwrap());
    stored(&mut session, done.epoch, done.rseq);

    // What the server refuses has its code, and no receipt.
    assert_eq!(press(&mut session, &stop), refused("replayed"));
    let unknown = click(2, Action::Stop, "wiki");
    assert_eq!(press(&mut session, &unknown), refused("unknown_app"));
    let other = Click {
        node: "app-2".to_owned(),
        ..click(3, Action::Stop, "blog")
    };
    assert_eq!(press(&mut session, &other), refused("wrong_node"));
    // One more key: the agent reads the id only, and the helper refuses the rest.
    let mut more = click(4, Action::Restart, "blog").to_bytes().unwrap();
    more.extend_from_slice(b"port = 22\n");
    send(&mut session, Kind::Click, more);
    assert_eq!(ack(&mut session), refused("bad_format"));
    assert_eq!(*node.ground.did.lock().unwrap(), ["stop shop"]);

    // Without an id there is nothing to answer.
    let nameless = b"format = starwalk-click\nversion = 1\nverb = stop\n".to_vec();
    send(&mut session, Kind::Click, nameless);
    assert_eq!(bye(&mut session), "bad_format");
}

/// The connection is lost while a click acts. The agent keeps nothing of the click, and its receipt still arrives.
#[test]
fn a_click_acts_once_when_the_connection_is_lost() {
    let mut node = Node::updated();
    let mut session = node.connected();
    node.ground.gate(true);
    let restart = click(1, Action::Restart, "shop");
    assert_eq!(press(&mut session, &restart), RECEIVED);
    // The app has something to do, so the next one is refused and not kept for later.
    let next = click(2, Action::Stop, "shop");
    assert_eq!(press(&mut session, &next), refused("busy"));
    drop(session);
    let (mut session, _) = node.welcomed();
    node.ground.gate(false);
    let done = receipt(&mut session);
    assert_eq!(done.reference.as_deref(), Some(restart.id.as_str()));
    stored(&mut session, done.epoch, done.rseq);
    drop(session);
    let (mut session, _) = node.welcomed();
    session.expect(Kind::Report, SOON).unwrap();
    assert_eq!(*node.ground.did.lock().unwrap(), ["restart shop"]);

    // With no helper behind it, the agent says so in a word that a click has.
    node.helper.take().unwrap().stop();
    let nobody = click(3, Action::Stop, "blog");
    assert_eq!(press(&mut session, &nobody), refused("busy"));
}

/// Approvals and bundles in the frames of version 2, and frames that do not hold what their header says.
#[test]
fn work_of_version_2() {
    let mut node = Node::updated();
    let mut session = node.connected();
    // An approval under a list, carried out once. Asked again, it is a duplicate.
    let stop = intent(9, "blog", Change::Stop);
    let approvals = [sha256(&stop).unwrap(), [1; 32]].into();
    let list = List { approvals }.to_bytes().unwrap();
    let over = key(1)
        .sign_hardware(Namespace::List, &list, 0x01, 1)
        .unwrap();
    let with_list = Parts {
        files: None,
        list: Some((sha256(&list).unwrap(), 1)),
        signatures: 0,
    };
    let approval = work(WorkKind::Intent, &[&stop, &list, &over], with_list);
    session.send(Kind::Work, approval.clone()).unwrap();
    assert_eq!(ack(&mut session), RECEIVED);
    let first = receipt(&mut session);
    assert_eq!(
        (first.result.as_str(), first.code.as_str()),
        ("applied", "ok")
    );
    assert_eq!(first.signatures[0].list, Some(sha256(&list).unwrap()));
    session.send(Kind::Work, approval).unwrap();
    assert_eq!(ack(&mut session), (WorkStatus::Duplicate, None));
    assert_eq!(receipt(&mut session), first);
    stored(&mut session, first.epoch, first.rseq);

    let mut narrow = policy();
    narrow.policy_version = 3;
    narrow.environments[0].clicks = vec![Allowed::Restart];
    let bundle = narrow.to_bytes().unwrap();
    let sent = signed_work(WorkKind::Bundle, &bundle, &[10]);
    session.send(Kind::Work, sent).unwrap();
    assert_eq!(ack(&mut session), RECEIVED);
    assert_eq!(receipt(&mut session).result, "installed");
    let stop = click(1, Action::Stop, "shop");
    assert_eq!(press(&mut session, &stop), refused("click_denied"));

    // One signature too few, files of another length, a list without its signature, and a header of version 1.
    let files = Parts {
        files: Some(5),
        ..signatures(1)
    };
    let list = Parts {
        list: Some(([1; 32], 1)),
        ..signatures(1)
    };
    let old = sw_docs::wire::Work {
        kind: WorkKind::Intent,
        id: DELIVERY.to_owned(),
        digest: [1; 32],
        signatures: 1,
    };
    let old = vec![old.to_bytes().unwrap(), b"item".to_vec(), b"sig".to_vec()];
    for (wrong, code) in [
        (
            work(WorkKind::Intent, &[b"item", b"sig"], signatures(2)),
            "bad_format",
        ),
        (
            work(WorkKind::Intent, &[b"item", b"four", b"sig"], files),
            "bad_format",
        ),
        (
            work(WorkKind::Intent, &[b"item", b"list", b"sig"], list),
            "bad_format",
        ),
        (old, "bad_version"),
    ] {
        session.send(Kind::Work, wrong).unwrap();
        assert_eq!(bye(&mut session), code);
        (session, _) = node.welcomed();
    }
}

/// Everything after the header goes to the helper as it came, up to the largest that fits.
#[test]
fn files_and_a_list_reach_the_helper_as_they_came() {
    static CAME: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
    let mut node = Node::updated();
    node.stand_in(|verb, sent| match verb {
        Verb::Decide => {
            *CAME.lock().unwrap() = sent.to_vec();
            Ok(Vec::new())
        }
        Verb::Find => Err("not_found"),
        Verb::Report => Ok(parts(&[b"a report", b"signature"])),
        _ => Ok(Vec::new()),
    });
    node.start_agent();
    let (mut session, _) = node.welcomed();
    let files = vec![b'f'; 524_288];
    let list = b"a list".to_vec();
    let sent: [&[u8]; 5] = [b"item", &files, &list, b"over the item", b"over the list"];
    let named = Parts {
        files: Some(524_288),
        list: Some((sha256(&list).unwrap(), 1)),
        signatures: 1,
    };
    let all = work(WorkKind::Intent, &sent, named);
    session.send(Kind::Work, all).unwrap();
    assert_eq!(ack(&mut session), RECEIVED);
    assert!(*CAME.lock().unwrap() == parts(&sent), "as it came");
}

/// A question may take the server a minute. A click that comes meanwhile is answered within 2 seconds, and the
/// answers to the questions follow.
#[test]
fn a_slow_question_holds_up_no_click() {
    let mut node = Node::updated();
    node.stand_in(|verb, sent| match verb {
        Verb::Report => Ok(parts(&[b"a report", b"signature"])),
        Verb::Facts => {
            std::thread::sleep(Duration::from_secs(4));
            Ok(parts(&[&sent[0], b"signature"]))
        }
        Verb::Logs => Ok(parts(&[b"header", b"signature", b"lines"])),
        _ => Ok(Vec::new()),
    });
    node.start_agent();
    let (mut session, _) = node.welcomed();
    let writes = Read {
        app: Some("shop".to_owned()),
        ..read(ReadKind::Writes)
    };
    let writes = writes.to_bytes().unwrap();
    send(&mut session, Kind::Read, writes.clone());
    let started = Instant::now();
    assert_eq!(
        press(&mut session, &click(1, Action::Stop, "shop")),
        RECEIVED
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    let logs = Read {
        app: Some("shop".to_owned()),
        ..read(ReadKind::Logs)
    };
    send(&mut session, Kind::Read, logs.to_bytes().unwrap());
    let logs = session.expect(Kind::Logs, SOON).unwrap();
    assert_eq!(logs.parts, [&b"header"[..], b"signature", b"lines"]);
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "before the facts"
    );
    // The question reaches the helper as it came.
    let facts = session.expect(Kind::Facts, SOON).unwrap();
    assert_eq!(facts.parts, [&writes[..], b"signature"]);
    // A look for new versions ends in a report.
    send(
        &mut session,
        Kind::Read,
        read(ReadKind::Look).to_bytes().unwrap(),
    );
    session.expect(Kind::Report, SOON).unwrap();
}
