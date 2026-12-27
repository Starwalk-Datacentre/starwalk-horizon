#![cfg(test)]
//! The agent (C5 11 and C10 12): the session, the delivery of receipts, the renewal, the TLS profile and its folder.
//! The clicks and the questions are in `clicks.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant, SystemTime};

use common::{
    NODE, Node, RECEIVED, SOON, ack, bye, click, conf, intent, key, policy, press, read, receipt,
    send, signed_work, stored, wait_for, welcome, welcome_with,
};
use sw_docs::Enrol;
use sw_docs::v2::Action;
use sw_docs::v2::approval::Change;
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::receipt::Receipt;
use sw_docs::v2::report::Report;
use sw_docs::v2::wire::ReadKind;
use sw_docs::wire::{Bye, Csr, Stored, WorkKind, WorkStatus};
use sw_frame::Kind;
use sw_sig::{Namespace, Require, claimed_key, verify};
use sw_testkit::horizon::{Ca, Came, Horizon, Listen};

const DUPLICATE: (WorkStatus, Option<String>) = (WorkStatus::Duplicate, None);

/// The rules of the tests under another version, which allow no more than those before.
fn rules(version: u32) -> Vec<u8> {
    let mut rules = policy();
    rules.policy_version = version;
    rules.to_bytes().unwrap()
}

#[test]
fn session_flow() {
    let mut node = Node::enrolled();
    node.start_agent();
    let (mut session, hello) = node.session();
    assert_eq!(
        (hello.node.as_str(), hello.protocols.clone()),
        (NODE, vec![2])
    );
    // The enrolment's receipt is the first of the journal, and nothing is stored yet.
    assert_eq!((hello.rseq, hello.stored), (1, 0));
    assert!(session.certificate.is_some(), "a client certificate");
    welcome(&mut session, 2);
    let first = receipt(&mut session);
    assert_eq!((first.epoch, first.rseq), (hello.epoch, 1));
    let report = session.expect(Kind::Report, SOON).unwrap();
    let report = Report::parse(&report.parts[0]).unwrap();
    assert_eq!((report.node.as_str(), report.rseq), (NODE, 1));
    stored(&mut session, hello.epoch, 1);
    wait_for("the queue empties", || node.queued() == 0);
    session.send(Kind::Ping, Vec::new()).unwrap();
    session.expect(Kind::Pong, SOON).unwrap();
    let question = read(ReadKind::Report).to_bytes().unwrap();
    send(&mut session, Kind::Read, question);
    assert!(matches!(session.next(SOON), Ok(Came::Frame(f)) if f.ftype == Kind::Report.byte()));
    // A second welcome is out of order.
    welcome(&mut session, 2);
    assert_eq!(bye(&mut session), "bad_format");

    // Work before the welcome, a version the node does not speak, a type it never gets, and no
    // welcome in time.
    let (mut session, hello) = node.session();
    assert_eq!(hello.stored, 1);
    let early = signed_work(WorkKind::Bundle, &rules(3), &[10]);
    session.send(Kind::Work, early).unwrap();
    assert_eq!(bye(&mut session), "bad_format");
    let (mut session, _) = node.session();
    welcome(&mut session, 1);
    assert_eq!(bye(&mut session), "bad_version");
    let (mut session, _) = node.welcomed();
    session
        .send_bytes(&[0x20, 2, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0])
        .unwrap();
    assert_eq!(bye(&mut session), "bad_format");
    let (mut session, _) = node.session();
    assert_eq!(bye(&mut session), "timeout");
    // A header whose body never comes.
    let (mut session, _) = node.welcomed();
    session.send_bytes(&[0x22, 1, 0, 0, 0, 40]).unwrap();
    assert_eq!(bye(&mut session), "timeout");
    // Quiet: a ping, and then the end.
    let (mut session, _) = node.session();
    welcome_with(&mut session, 2, 5, 15);
    let started = Instant::now();
    session.expect(Kind::Ping, Duration::from_secs(8)).unwrap();
    assert!(started.elapsed() >= Duration::from_secs(5));
    let seen = session.closed(Duration::from_secs(15)).unwrap();
    let last = seen.last().unwrap();
    assert_eq!(Bye::parse(&last.parts[0]).unwrap().code, "idle");
}

#[test]
fn delivery() {
    let mut node = Node::updated();
    let mut session = node.connected();
    let held = node.newest();

    // Work, its answer and its receipt.
    let bundle = signed_work(WorkKind::Bundle, &rules(3), &[10]);
    session.send(Kind::Work, bundle.clone()).unwrap();
    assert_eq!(ack(&mut session), RECEIVED);
    let first = receipt(&mut session);
    assert_eq!((first.rseq, first.result.as_str()), (held + 1, "installed"));
    // The same work again, not yet stored: duplicate, and the receipt again.
    session.send(Kind::Work, bundle.clone()).unwrap();
    assert_eq!(ack(&mut session), DUPLICATE);
    assert_eq!(receipt(&mut session), first);
    // Lost after the receipt: it comes again on the next session, until it is stored.
    drop(session);
    let (mut session, hello) = node.welcomed();
    assert_eq!((hello.rseq, hello.stored), (held + 1, held));
    assert_eq!(receipt(&mut session), first);
    stored(&mut session, hello.epoch, held + 1);
    wait_for("the queue empties", || node.queued() == 0);
    drop(session);
    let (mut session, _) = node.welcomed();
    session.expect(Kind::Report, SOON).unwrap();
    // Once stored, a duplicate is answered and the receipt is not sent again.
    session.send(Kind::Work, bundle).unwrap();
    assert_eq!(ack(&mut session), DUPLICATE);
    // A lower STORED is believed, and what follows it is sent again.
    stored(&mut session, hello.epoch, held);
    assert_eq!(receipt(&mut session), first);
    stored(&mut session, hello.epoch, held + 1);

    // Lost right after the work: the decision is made once, and its receipt arrives later.
    let next = signed_work(WorkKind::Bundle, &rules(4), &[10]);
    session.send(Kind::Work, next).unwrap();
    drop(session);
    let (mut session, _) = node.welcomed();
    let got = receipt(&mut session);
    assert_eq!((got.rseq, got.policy_version), (held + 2, 4));
    stored(&mut session, got.epoch, got.rseq);

    // An approval, whose action this build refuses with a receipt, delivered twice.
    let remove = intent(1, "blog", Change::Remove { delete: true });
    let approval = signed_work(WorkKind::Intent, &remove, &[1]);
    session.send(Kind::Work, approval.clone()).unwrap();
    assert_eq!(ack(&mut session), RECEIVED);
    let refused_one = receipt(&mut session);
    assert_eq!(refused_one.code, "bad_version");
    session.send(Kind::Work, approval).unwrap();
    assert_eq!(ack(&mut session), DUPLICATE);
    assert_eq!(receipt(&mut session), refused_one);
    stored(&mut session, refused_one.epoch, refused_one.rseq);

    // A click whose session is lost while it acts: its receipt waits for the next one.
    node.ground.gate(true);
    let restart = click(1, Action::Restart, "shop");
    assert_eq!(press(&mut session, &restart), RECEIVED);
    drop(session);
    node.ground.gate(false);
    let (mut session, _) = node.welcomed();
    let done = receipt(&mut session);
    assert_eq!(done.reference.as_deref(), Some(restart.id.as_str()));

    // A header that promises another number of signatures.
    let mut parts = signed_work(WorkKind::Bundle, &rules(5), &[10, 10]);
    parts.pop();
    session.send(Kind::Work, parts).unwrap();
    assert_eq!(bye(&mut session), "bad_format");
}

#[test]
fn renew() {
    let mut node = Node::enrolled();
    // An identity installed 46 days ago is due.
    let identity = node.paths.agent_dir.join("identity.pem");
    let pending = node.paths.agent_dir.join("pending.pem");
    std::fs::rename(&pending, &identity).unwrap();
    let old = SystemTime::now() - Duration::from_secs(46 * 86_400);
    std::fs::File::options()
        .write(true)
        .open(&identity)
        .unwrap()
        .set_modified(old)
        .unwrap();
    node.start_agent();
    let (mut session, _) = node.welcomed();
    let first_certificate = session.certificate.clone();
    let frame = session.expect(Kind::Renew, SOON);
    let frame = match frame {
        Ok(frame) => frame,
        Err(_) => session.expect(Kind::Renew, SOON).unwrap(),
    };
    let csr = Csr::parse(&frame.parts[0]).unwrap();
    assert_eq!((csr.node.as_str(), csr.purpose.as_str()), (NODE, "renew"));
    let proof = [csr.public_key.blob().to_vec()];
    verify(
        &frame.parts[1],
        &frame.parts[0],
        Namespace::Csr,
        &proof,
        Require::Any,
    )
    .unwrap();
    // A certificate for another key is ignored.
    let other = key(50).software().unwrap();
    let wrong = node.ca.node_certificate(NODE, &other).unwrap();
    session.send(Kind::Cert, vec![wrong.into_bytes()]).unwrap();
    session.send(Kind::Ping, Vec::new()).unwrap();
    session.expect(Kind::Pong, SOON).unwrap();
    assert!(pending.exists());
    // So is one for the right key that another CA signed.
    let stranger = Ca::new().unwrap();
    let foreign = stranger.node_certificate(NODE, &csr.public_key).unwrap();
    session
        .send(Kind::Cert, vec![foreign.into_bytes()])
        .unwrap();
    session.send(Kind::Ping, Vec::new()).unwrap();
    session.expect(Kind::Pong, SOON).unwrap();
    assert!(pending.exists());
    let before = node.identity();
    let right = node.ca.node_certificate(NODE, &csr.public_key).unwrap();
    session.send(Kind::Cert, vec![right.into_bytes()]).unwrap();
    wait_for("the pair is installed", || {
        !pending.exists() && node.identity() != before
    });
    drop(session);
    let (session, _) = node.welcomed();
    assert_ne!(session.certificate, first_certificate);
}

#[test]
fn tls_profile() {
    let node = Node::enrolled();
    let failing = |horizon: Horizon| {
        let conf = conf(horizon.port().unwrap());
        std::fs::write(&node.paths.node_conf, conf).unwrap();
        let agent = node.agent();
        let accept = std::thread::spawn(move || horizon.accept(SOON).map(|_| ()));
        let result = agent.once(&AtomicBool::new(false), true);
        assert!(accept.join().unwrap().is_err(), "the handshake finished");
        result.expect_err("no session")
    };
    let old = Listen {
        versions: &[&rustls::version::TLS12],
        ..Listen::default()
    };
    let why = failing(Horizon::new(&node.ca, &old).unwrap());
    assert!(why.contains("handshake"), "{why}");
    let elsewhere = Listen {
        certificate_for: "10.0.0.9",
        ..Listen::default()
    };
    failing(Horizon::new(&node.ca, &elsewhere).unwrap());
    let stranger = Ca::new().unwrap();
    failing(Horizon::new(&stranger, &Listen::default()).unwrap());
    // And a good one is accepted, with the node's own certificate.
    let conf = conf(node.horizon.port().unwrap());
    std::fs::write(&node.paths.node_conf, conf).unwrap();
    let mut node = node;
    node.start_agent();
    let (session, _) = node.session();
    assert!(session.certificate.is_some());
}

#[test]
fn agent_dir() {
    let mut node = Node::enrolled();
    let dir = node.paths.agent_dir.clone();
    node.start_agent();
    let (mut session, hello) = node.welcomed();
    // Enrolment's pair was installed as one file: one key and the certificate.
    wait_for("the pair is installed", || {
        !dir.join("pending.pem").exists()
    });
    let identity = String::from_utf8(node.identity()).unwrap();
    assert_eq!(identity.matches("PRIVATE KEY").count(), 2, "one key");
    assert!(identity.contains("CERTIFICATE"));
    let first = receipt(&mut session);
    // A damaged queue file is deleted and asked for again.
    let queued = dir.join("queue").join(format!("{}-1", hello.epoch));
    wait_for("the receipt is queued", || queued.exists());
    std::fs::write(&queued, b"damaged").unwrap();
    drop(session);
    // A pending.pem with no certificate is left alone at a reconnect, where an enrolment may be
    // under way, and the identity in use stays.
    std::fs::write(dir.join("pending.pem"), b"half").unwrap();
    let (mut session, _) = node.welcomed();
    assert_eq!(receipt(&mut session), first);
    assert!(dir.join("pending.pem").exists());
    assert_eq!(node.identity(), identity.as_bytes());
    drop(session);
    // When the agent starts, it is deleted (C10 7).
    node.stop_agent();
    node.start_agent();
    let (mut session, _) = node.welcomed();
    assert_eq!(receipt(&mut session), first);
    assert!(!dir.join("pending.pem").exists());
    assert_eq!(node.identity(), identity.as_bytes());
    // The stored position is kept in agent.state.
    stored(&mut session, hello.epoch, 1);
    wait_for("agent.state", || {
        std::fs::read(dir.join("agent.state")).is_ok_and(|b| {
            Stored::parse(&b)
                == Ok(Stored {
                    epoch: hello.epoch,
                    rseq: 1,
                })
        })
    });
}

/// Enrolling a running node again: the agent leaves the new key alone until it has its
/// certificate, also when it reconnects in between, and then connects with it.
#[test]
fn enrolled_again_while_running() {
    let mut node = Node::enrolled();
    node.start_agent();
    let (session, _) = node.welcomed();
    let old = session.certificate.clone();
    let begun = node.enrol_begin(true);
    drop(session);
    let (session, _) = node.welcomed();
    assert_eq!(session.certificate, old);
    assert!(node.paths.agent_dir.join("pending.pem").exists());
    node.enrol_finish(&begun, &rules(2));
    drop(session);
    let (session, _) = node.welcomed();
    assert_ne!(session.certificate, old);
    assert!(!node.paths.agent_dir.join("pending.pem").exists());
}

/// A receipt that was never confirmed, then the node added again: Horizon holds only the new key,
/// so the agent sends what that key signed and nothing older (C5 7).
#[test]
fn enrolled_again_sends_nothing_the_old_key_signed() {
    let mut node = Node::enrolled();
    node.start_agent();
    let (mut session, _) = node.welcomed();
    let unconfirmed = receipt(&mut session);
    node.stop_agent();
    drop(session);
    assert_eq!(node.queued(), 1);

    let begun = node.enrol_begin(true);
    node.enrol_finish(&begun, &rules(2));
    let new_key = Enrol::parse(&begun[1]).unwrap().report_key;
    node.start_agent();
    let (mut session, hello) = node.welcomed();
    assert!(hello.epoch > unconfirmed.epoch);
    let frame = session.expect(Kind::Receipt, SOON).unwrap();
    assert_eq!(claimed_key(&frame.parts[1]), Some(new_key));
    let first = Receipt::parse(&frame.parts[0]).unwrap();
    assert_eq!((first.epoch, first.rseq), (hello.epoch, 1));
    stored(&mut session, hello.epoch, 1);
    wait_for("the queue empties", || node.queued() == 0);
}

/// A busy connection that always holds part of the next frame is not slow.
#[test]
fn steady_traffic_is_not_a_timeout() {
    let mut node = Node::enrolled();
    node.start_agent();
    let (mut session, _) = node.welcomed();
    // A PING is the two bytes 0x04 0x00. Each write ends one and starts the next.
    session.send_bytes(&[0x04]).unwrap();
    for _ in 0..12 {
        std::thread::sleep(Duration::from_millis(200));
        session.send_bytes(&[0x00, 0x04]).unwrap();
    }
    session.send_bytes(&[0x00]).unwrap();
    let mut pongs = 0;
    while pongs < 13 {
        match session.next(SOON).unwrap() {
            Came::Frame(frame) if frame.ftype == Kind::Pong.byte() => pongs += 1,
            Came::Frame(frame) if frame.ftype == Kind::Bye.byte() => {
                panic!("said bye: {:?}", Bye::parse(&frame.parts[0]))
            }
            Came::Frame(_) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// A receipt that the helper wrote on its own reaches Horizon before the report that names it.
#[test]
fn receipts_go_before_the_report_that_names_them() {
    let mut node = Node::enrolled();
    node.start_agent();
    let (mut session, hello) = node.welcomed();
    receipt(&mut session);
    stored(&mut session, hello.epoch, 1);
    std::fs::write(node.layout.etc_dir.join("policy"), rules(3)).unwrap();
    let mut held = 1;
    loop {
        match session.next(SOON).unwrap() {
            Came::Frame(frame) if frame.ftype == Kind::Receipt.byte() => {
                let receipt = Receipt::parse(&frame.parts[0]).unwrap();
                assert_eq!(receipt.code, "policy_changed");
                held = receipt.rseq;
            }
            Came::Frame(frame) if frame.ftype == Kind::Report.byte() => {
                let report = Report::parse(&frame.parts[0]).unwrap();
                assert!(
                    report.rseq <= held,
                    "a report names {} too soon",
                    report.rseq
                );
                if report.rseq == 2 {
                    break;
                }
            }
            Came::Frame(_) => {}
            other => panic!("{other:?}"),
        }
    }
}

/// A decision right after a receipt that the helper wrote on its own: Horizon takes receipts only in order (C10
/// 9.3), so the older one goes first. Sent the other way round, the newer one was refused, counted as sent and
/// never tried again, and everything after it was held back until the session ended.
#[test]
fn a_decision_does_not_overtake_an_older_receipt() {
    let mut node = Node::enrolled();
    // A report brings every older receipt with it, so there is none between the change and the work.
    node.timing.report_every = Duration::from_secs(600);
    node.start_agent();
    let (mut session, hello) = node.welcomed();
    receipt(&mut session);
    stored(&mut session, hello.epoch, 1);
    session.expect(Kind::Report, SOON).unwrap();
    std::fs::write(node.layout.etc_dir.join("policy"), rules(3)).unwrap();
    node.root(Verb::Reload, &Hcall::default(), Vec::new());
    // Nobody the policy knows signed it, so the server refuses it at once, with a receipt.
    let work = signed_work(WorkKind::Intent, &intent(901, "wiki", Change::Stop), &[9]);
    session.send(Kind::Work, work).unwrap();
    ack(&mut session);
    let (local, decided) = (receipt(&mut session), receipt(&mut session));
    assert_eq!((local.rseq, local.code.as_str()), (2, "policy_changed"));
    assert_eq!((decided.rseq, decided.result.as_str()), (3, "refused"));
    stored(&mut session, hello.epoch, 2);
    stored(&mut session, hello.epoch, 3);
    wait_for("the queue empties", || node.queued() == 0);
}
