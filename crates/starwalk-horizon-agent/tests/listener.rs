//! The agent listener over TLS against a stand-in node (C5 14, C10 12 and the node half of C7
//! `denylist_timing`). The certificates come from the real issuer.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::time::{Duration, Instant};

use common::{
    Identity, SOON, World, bye, hello, hello_text, nothing_yet, now, quick, receipt_text, refused,
};
use starwalk_horizon_agent::Timing;
use sw_docs::v2::Action;
use sw_docs::v2::click::{Click, Target};
use sw_docs::v2::wire::{Lines, Read, ReadKind, WorkAck};
use sw_docs::{Csr, Icall, Op, RecordState, Stored, Welcome, WorkStatus};
use sw_frame::{Frame, Kind};
use sw_horizon::outbox::{self, Asks};
use sw_horizon::{inbox, registry};
use sw_sig::{Namespace, Signer};
use sw_testkit::TestKey;
use sw_testkit::horizon::Came;
use sw_testkit::node::{Connect, Node, client_config};

#[test]
fn tls_profile() {
    let world = World::at("tls", now() - 100 * 86_400);
    // A node certificate that has ended since, and listener certificates made new now.
    let expired = world.certificate("app-1", 9);
    world.clock.set_unix(i64::try_from(now()).unwrap() - 5);
    world.ask(
        starwalk_horizon_issuer::Door::Root,
        starwalk_horizon_issuer::Who::Root,
        Op::ServerCerts,
        &Icall::default(),
    );
    let web = world.enrol("web-1", 1);
    let listener = world.listener(quick());
    let ca = world.agent_ca();

    let mut node = web.session(&world, &listener);
    node.send(Kind::Ping, Vec::new()).unwrap();
    node.expect(Kind::Pong, SOON).unwrap();
    // A second connection with the same settings is a full handshake again.
    let again = Node::connect(listener.address(), web.config(&world)).unwrap();
    assert!(!again.resumed(), "a session was resumed");

    let tls12 = Connect {
        versions: &[&rustls::version::TLS12],
        ..Connect::node(&ca, &web.certificate, &web.key)
    };
    assert!(Node::connect(listener.address(), client_config(&tls12).unwrap()).is_err());

    let none = Connect {
        identity: None,
        ..Connect::node(&ca, &web.certificate, &web.key)
    };
    refused(Node::connect(
        listener.address(),
        client_config(&none).unwrap(),
    ));

    // A person's certificate is of the other tree.
    let person = world.ask(
        starwalk_horizon_issuer::Door::Root,
        starwalk_horizon_issuer::Who::Root,
        Op::IssuePerson,
        &Icall {
            name: Some("admin-ops".to_owned()),
            ..Icall::default()
        },
    );
    let opened = sw_pkcs12_open(&person);
    let wrong_tree = Connect::node(&ca, &opened.0, &opened.1);
    refused(Node::connect(
        listener.address(),
        client_config(&wrong_tree).unwrap(),
    ));

    world.record("app-1", &expired.report, RecordState::Active);
    refused(Node::connect(listener.address(), expired.config(&world)));

    // Cut off: on the denylist, the handshake ends.
    let edge = world.enrol("edge-1", 2);
    revoke_node(&world, "edge-1");
    std::thread::sleep(Duration::from_millis(300));
    refused(Node::connect(listener.address(), edge.config(&world)));

    // The other protocol name is refused by TLS, and none at all closes without a word.
    let other = Connect {
        alpn: b"h2",
        ..Connect::node(&ca, &web.certificate, &web.key)
    };
    assert!(Node::connect(listener.address(), client_config(&other).unwrap()).is_err());

    // A certificate that no registry holds gets BYE with denied.
    let stranger = world.certificate("db-1", 3);
    let mut unknown = stranger.connect(&world, &listener);
    hello(&mut unknown, "db-1");
    assert_eq!(bye(&mut unknown), "denied");
    listener.stop();
}

#[test]
fn session_flow() {
    let world = World::new("flow");
    let web = world.enrol("web-1", 1);
    let listener = world.listener(quick());

    let mut node = web.connect(&world, &listener);
    node.send(Kind::Ping, Vec::new()).unwrap();
    assert_eq!(bye(&mut node), "bad_format", "a frame before HELLO");

    let mut node = web.connect(&world, &listener);
    hello(&mut node, "edge-1");
    assert_eq!(bye(&mut node), "denied", "another node's name");

    let mut node = web.connect(&world, &listener);
    node.send(Kind::Hello, vec![hello_text("web-1", "3")])
        .unwrap();
    assert_eq!(bye(&mut node), "bad_version");

    // Of the versions that both speak, the newest.
    let mut node = web.connect(&world, &listener);
    node.send(Kind::Hello, vec![hello_text("web-1", "1,2")])
        .unwrap();
    let welcome = node.expect(Kind::Welcome, SOON).unwrap();
    assert_eq!(Welcome::parse(&welcome.parts[0]).unwrap().protocol, 2);
    drop(node);

    let mut node = web.connect(&world, &listener);
    assert_eq!(bye(&mut node), "timeout", "no HELLO");

    // A second HELLO is out of order.
    let other = world.enrol("app-1", 4);
    let mut node = other.session(&world, &listener);
    hello(&mut node, "app-1");
    assert_eq!(bye(&mut node), "bad_format");

    // Quiet: a PING, then BYE with idle.
    let mut node = web.session(&world, &listener);
    node.expect(Kind::Ping, SOON).unwrap();
    node.send(Kind::Pong, Vec::new()).unwrap();
    assert_eq!(bye(&mut node), "idle");

    // A body that stops half way.
    let mut node = web.session(&world, &listener);
    node.send_bytes(&[Kind::Report.byte(), 2, 0, 0, 0, 10, 0, 0, 0, 10, b'a'])
        .unwrap();
    assert_eq!(bye(&mut node), "timeout");
    listener.stop();
}

/// The C5 frame limits over the wire: nothing past a wrong header is read.
#[test]
fn frame_limits() {
    let world = World::new("limits");
    let web = world.enrol("web-1", 1);
    for (bytes, code) in [
        // A report of one byte over its limit, a type that only Horizon sends, and an empty part.
        (
            vec![0x20, 2, 0x00, 0x11, 0x00, 0x01, 0, 0, 0, 1],
            "too_large",
        ),
        (
            vec![0x10, 3, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1],
            "bad_format",
        ),
        (vec![0x21, 2, 0, 0, 0, 0, 0, 0, 0, 1], "bad_format"),
        (vec![0x7f, 0], "bad_format"),
    ] {
        // A listener of its own for each: three of these from one node would bar it.
        let listener = world.listener(quick());
        let mut node = web.session(&world, &listener);
        node.send_bytes(&bytes).unwrap();
        assert_eq!(bye(&mut node), code, "{bytes:?}");
        listener.stop();
    }
}

fn stored(node: &mut Node) -> (u32, u32) {
    let frame = node.expect(Kind::Stored, SOON).unwrap();
    let stored = Stored::parse(&frame.parts[0]).unwrap();
    (stored.epoch, stored.rseq)
}

fn held(world: &World) -> Vec<String> {
    sw_horizon::files::names(&world.layout.inbox(), 100_000)
        .unwrap()
        .into_iter()
        .filter(|n| n.contains("-receipt-"))
        .collect()
}

#[test]
fn stored_lines() {
    let world = World::new("lines");
    let web = world.enrol("web-1", 1);
    // Lines 3 to 5 must be the node's name, the epoch and the place, in that form.
    let text =
        |lines: &str| format!("format = starwalk-receipt\nversion = 1\n{lines}kind = bundle\n");
    for lines in [
        "node = edge-1\nepoch = 7\nrseq = 1\n",
        "node = web-1\nrseq = 1\nepoch = 7\n",
        "node = web-1\nepoch = 07\nrseq = 1\n",
        "node = web-1\nepoch = 7\nrseq = one\n",
    ] {
        // A listener of its own for each: three of these from one node would bar it.
        let listener = world.listener(quick());
        let mut node = web.session(&world, &listener);
        let document = text(lines).into_bytes();
        let signature = web.signed(Namespace::Report, &document);
        node.send(Kind::Receipt, vec![document, signature]).unwrap();
        assert_eq!(bye(&mut node), "bad_format", "{lines}");
        listener.stop();
    }
    assert!(held(&world).is_empty(), "nothing is stored");

    // A signature by another key is checked first.
    let listener = world.listener(quick());
    let mut node = web.session(&world, &listener);
    let document = receipt_text("web-1", 7, 1);
    let signature = TestKey::new(50)
        .unwrap()
        .sign_software(Namespace::Report, &document)
        .unwrap();
    node.send(Kind::Receipt, vec![document, signature]).unwrap();
    assert_eq!(bye(&mut node), "bad_signature");
    assert!(held(&world).is_empty());
    listener.stop();
}

#[test]
fn listener_stored() {
    let world = World::new("stored");
    let web = world.enrol("web-1", 1);
    let listener = world.listener(quick());
    let mut node = web.session(&world, &listener);
    web.receipt(&mut node, 7, 2);
    assert_eq!(stored(&mut node), (0, 0), "a gap before the first");
    web.receipt(&mut node, 7, 1);
    assert_eq!(stored(&mut node), (7, 1));
    web.receipt(&mut node, 7, 2);
    assert_eq!(stored(&mut node), (7, 2));
    web.receipt(&mut node, 7, 1);
    assert_eq!(stored(&mut node), (7, 2), "it has it");
    web.receipt(&mut node, 7, 4);
    assert_eq!(stored(&mut node), (7, 2), "one is missing");
    web.receipt(&mut node, 9, 2);
    assert_eq!(stored(&mut node), (7, 2), "a new epoch starts at 1");
    web.receipt(&mut node, 9, 1);
    assert_eq!(stored(&mut node), (9, 1));
    web.receipt(&mut node, 7, 3);
    assert_eq!(stored(&mut node), (9, 1), "an older epoch");
    assert_eq!(held(&world).len(), 3);
    drop(node);
    listener.stop();

    // A stop between the inbox file and the position: the receipt comes again and is stored again, and the
    // parse process takes the copy.
    std::fs::remove_file(world.layout.positions().join("web-1")).unwrap();
    let listener = world.listener(quick());
    let mut node = web.session(&world, &listener);
    web.receipt(&mut node, 9, 1);
    assert_eq!(stored(&mut node), (9, 1));
    assert_eq!(held(&world).len(), 4);
    listener.stop();
}

#[test]
fn replaced() {
    let world = World::new("replaced");
    let web = world.enrol("web-1", 1);
    let listener = world.listener(quick());
    let mut first = web.session(&world, &listener);
    let mut second = web.session(&world, &listener);
    assert_eq!(bye(&mut first), "replaced");
    second.send(Kind::Ping, Vec::new()).unwrap();
    second.expect(Kind::Pong, SOON).unwrap();
    // The one that is left is replaced in turn, so the first did not take it off the list.
    let mut third = web.session(&world, &listener);
    assert_eq!(bye(&mut second), "replaced");
    third.send(Kind::Ping, Vec::new()).unwrap();
    third.expect(Kind::Pong, SOON).unwrap();
    listener.stop();
}

#[test]
fn rate_limits() {
    let world = World::new("rates");
    let web = world.enrol("web-1", 1);
    let edge = world.enrol("edge-1", 2);
    // The numbers of C5 10.
    let timing = Timing::default();
    let seconds = Duration::from_secs;
    assert_eq!(
        (timing.handshake, timing.hello, timing.body),
        (seconds(10), seconds(10), seconds(30))
    );
    assert_eq!((timing.ping, timing.idle), (seconds(30), seconds(90)));
    assert_eq!((timing.frames_a_minute, timing.minute), (400, seconds(60)));
    assert_eq!(timing.work_a_minute, 60);
    assert!(timing.outbox <= Duration::from_millis(250));
    assert_eq!(
        (timing.bad_window, timing.ban),
        (seconds(600), seconds(900))
    );
    assert_eq!(timing.denylist, seconds(60));

    let mut quickly = quick();
    quickly.idle = seconds(30);
    quickly.ping = seconds(30);
    quickly.ban = seconds(2);
    let listener = world.listener(quickly);
    let mut node = web.session(&world, &listener);
    // HELLO was the first frame of the minute.
    for _ in 0..399 {
        node.send(Kind::Ping, Vec::new()).unwrap();
    }
    for _ in 0..399 {
        node.expect(Kind::Pong, SOON).unwrap();
    }
    node.send(Kind::Ping, Vec::new()).unwrap();
    assert_eq!(bye(&mut node), "rate");

    // Three frames that end a session in ten minutes: no new session.
    for _ in 0..3 {
        let mut node = edge.session(&world, &listener);
        node.send_bytes(&[0x7f, 0]).unwrap();
        assert_eq!(bye(&mut node), "bad_format");
    }
    let mut barred = edge.connect(&world, &listener);
    assert_eq!(bye(&mut barred), "rate");
    std::thread::sleep(Duration::from_millis(2100));
    let mut back = edge.session(&world, &listener);
    back.send(Kind::Ping, Vec::new()).unwrap();
    back.expect(Kind::Pong, SOON).unwrap();
    listener.stop();

    // The frames count against the node, not the session: the next one is turned away at once.
    let listener = world.listener(quickly);
    let mut node = web.session(&world, &listener);
    for _ in 0..400 {
        node.send(Kind::Ping, Vec::new()).unwrap();
    }
    assert_eq!(bye(&mut node), "rate");
    let mut again = web.connect(&world, &listener);
    hello(&mut again, "web-1");
    assert_eq!(bye(&mut again), "rate");
    listener.stop();

    // Work goes out at the rate the node decides it, however much is queued.
    let paced = world.enrol("db-1", 6);
    let ids = [
        "1k2f9qxm4a8b6c3d5e1g0h2j4n",
        "2k2f9qxm4a8b6c3d5e1g0h2j4n",
        "3k2f9qxm4a8b6c3d5e1g0h2j4n",
    ];
    for (n, id) in ids.iter().enumerate() {
        outbox::queue(
            &world.layout,
            "db-1",
            id,
            Asks::Work,
            &work(id),
            1000 + n as u64,
        )
        .unwrap()
        .unwrap();
    }
    let mut slow = quickly;
    slow.minute = seconds(2);
    slow.work_a_minute = 2;
    let listener = world.listener(slow);
    let started = Instant::now();
    let mut node = paced.session(&world, &listener);
    assert_eq!(work_id(&node.expect(Kind::Work, SOON).unwrap()), ids[0]);
    assert_eq!(work_id(&node.expect(Kind::Work, SOON).unwrap()), ids[1]);
    assert_eq!(work_id(&node.expect(Kind::Work, SOON).unwrap()), ids[2]);
    assert!(
        started.elapsed() >= Duration::from_millis(1800),
        "sent at once"
    );
    listener.stop();

    // Over capacity.
    let mut options = starwalk_horizon_agent::Options::new(
        world.layout.clone(),
        "127.0.0.1:0".parse().unwrap(),
        common::quiet,
    );
    options.timing = quick();
    options.most_sessions = 1;
    let listener = starwalk_horizon_agent::start(options).unwrap();
    let _first = paced.session(&world, &listener);
    let mut second = edge.connect(&world, &listener);
    assert_eq!(bye(&mut second), "busy");
    listener.stop();
}

const DAY: u64 = 86_400;

/// A renewal request for `node` with the key of `seed`, signed by the key of `signer`.
fn renew_request(node: &str, seed: u8, signer: u8, time: u64) -> Vec<Vec<u8>> {
    let public = Signer::from_seed(&[seed; 32]).unwrap().public().clone();
    let document = Csr {
        node: node.to_owned(),
        purpose: "renew".to_owned(),
        public_key: public,
        time,
    }
    .to_bytes()
    .unwrap();
    let signature = Signer::from_seed(&[signer; 32])
        .unwrap()
        .sign(Namespace::Csr, &document)
        .unwrap();
    vec![document, signature]
}

#[test]
fn renew() {
    let mut world = World::at("renew", now() - 45 * DAY);
    world.serve_issuer();
    let web = world.enrol("web-1", 1);
    world.clock.advance(45 * DAY);
    let listener = world.listener(quick());
    let mut node = web.session(&world, &listener);
    node.send(Kind::Renew, renew_request("web-1", 60, 60, now()))
        .unwrap();
    let cert = node.expect(Kind::Cert, SOON).unwrap();
    let pem = String::from_utf8(cert.parts[0].clone()).unwrap();
    // The new pair works at once, and it is the new key's.
    let renewed = Identity {
        name: "web-1".to_owned(),
        certificate: pem,
        serial: String::new(),
        key: sw_sig::private_key_pem(&[60; 32]),
        report: TestKey::new(101).unwrap(),
    };
    let mut again = renewed.session(&world, &listener);
    assert_eq!(bye(&mut node), "replaced");
    again.send(Kind::Ping, Vec::new()).unwrap();
    again.expect(Kind::Pong, SOON).unwrap();
    drop(again);

    for (frame, code) in [
        (renew_request("web-1", 61, 62, now()), "bad_signature"),
        (renew_request("web-1", 61, 61, now() - 301), "denied"),
        // Ahead of the window by more than the test can take: a second passing would make 301 into 300.
        (renew_request("web-1", 61, 61, now() + 360), "denied"),
        (renew_request("edge-1", 61, 61, now()), "denied"),
    ] {
        let mut node = web.session(&world, &listener);
        node.send(Kind::Renew, frame).unwrap();
        assert_eq!(bye(&mut node), code);
    }
    listener.stop();
}

/// A `WORK` frame for the outbox: a bundle, which the listener does not read.
fn work(id: &str) -> Vec<u8> {
    work_of(id, 2)
}

fn work_of(id: &str, version: u32) -> Vec<u8> {
    let header = format!(
        "format = starwalk-work\nversion = {version}\nkind = bundle\nid = {id}\ndigest = sha256:{}\nsignatures = 1\n",
        "0".repeat(64)
    );
    Frame::new(
        Kind::Work.byte(),
        vec![header.into_bytes(), b"item".to_vec(), b"signature".to_vec()],
    )
    .to_bytes()
    .unwrap()
}

fn work_id(frame: &Frame) -> String {
    sw_docs::v2::wire::Work::parse(&frame.parts[0]).unwrap().id
}

const FIRST: &str = "1k2f9qxm4a8b6c3d5e1g0h2j4n";
const SECOND: &str = "2k2f9qxm4a8b6c3d5e1g0h2j4n";

fn ack(node: &mut Node, id: &str, status: WorkStatus, code: Option<&str>) {
    let ack = WorkAck {
        id: id.to_owned(),
        status,
        code: code.map(str::to_owned),
    };
    node.send(Kind::WorkAck, vec![ack.to_bytes().unwrap()])
        .unwrap();
}

#[test]
fn outbox_flow() {
    let world = World::new("outbox");
    let web = world.enrol("web-1", 1);
    // Queued later first: the send order is the name order.
    outbox::queue(
        &world.layout,
        "web-1",
        SECOND,
        Asks::Work,
        &work(SECOND),
        2000,
    )
    .unwrap()
    .unwrap();
    outbox::queue(
        &world.layout,
        "web-1",
        FIRST,
        Asks::Work,
        &work(FIRST),
        1000,
    )
    .unwrap()
    .unwrap();
    // A damaged file is skipped.
    std::fs::write(
        world
            .layout
            .outbox()
            .join("web-1")
            .join(format!("00000000001-{FIRST}.work")),
        b"not a frame",
    )
    .unwrap();
    let listener = world.listener(quick());
    let mut node = web.session(&world, &listener);
    assert_eq!(work_id(&node.expect(Kind::Work, SOON).unwrap()), FIRST);
    assert_eq!(work_id(&node.expect(Kind::Work, SOON).unwrap()), SECOND);
    ack(&mut node, FIRST, WorkStatus::Received, None);
    ack(&mut node, SECOND, WorkStatus::Received, None);
    // Not sent twice in one session.
    node.send(Kind::Ping, Vec::new()).unwrap();
    node.expect(Kind::Pong, SOON).unwrap();
    nothing_yet(&mut node, Duration::from_millis(400));
    drop(node);

    // Sent again after a reconnect, and again after a busy node's wait.
    let mut node = web.session(&world, &listener);
    assert_eq!(work_id(&node.expect(Kind::Work, SOON).unwrap()), FIRST);
    assert_eq!(work_id(&node.expect(Kind::Work, SOON).unwrap()), SECOND);
    ack(&mut node, FIRST, WorkStatus::Refused, Some("busy"));
    ack(&mut node, SECOND, WorkStatus::Refused, Some("bad_format"));
    let asked = Instant::now();
    assert_eq!(work_id(&node.expect(Kind::Work, SOON).unwrap()), FIRST);
    assert!(
        asked.elapsed() >= Duration::from_millis(400),
        "sent at once"
    );
    nothing_yet(&mut node, Duration::from_millis(800));
    listener.stop();
}

fn click(node: &str, id: &str) -> Vec<u8> {
    let click = Click {
        id: id.to_owned(),
        node: node.to_owned(),
        created: now(),
        verb: Action::Stop,
        target: Target::App("shop".to_owned()),
        by: "admin-ops".to_owned(),
    };
    one_part(Kind::Click, click.to_bytes().unwrap())
}

fn one_part(kind: Kind, part: Vec<u8>) -> Vec<u8> {
    Frame::new(kind.byte(), vec![part]).to_bytes().unwrap()
}

/// A question for the logs of an app, in the words of this version.
fn read_of(id: &str, version: u32) -> Vec<u8> {
    let part = if version == 1 {
        sw_docs::Read {
            id: id.to_owned(),
            logs: true,
            app: Some("shop".to_owned()),
            lines: Some(100),
            since: None,
        }
        .to_bytes()
    } else {
        Read {
            id: id.to_owned(),
            kind: ReadKind::Logs,
            app: Some("shop".to_owned()),
            container: None,
            docker: Vec::new(),
            image: None,
            lines: Lines::default(),
        }
        .to_bytes()
    };
    one_part(Kind::Read, part.unwrap())
}

fn put(world: &World, node: &str, id: &str, asks: Asks, frame: &[u8], queued: u64) {
    outbox::queue(&world.layout, node, id, asks, frame, queued)
        .unwrap()
        .unwrap();
}

/// Waits until a second later than now, so that what is queued next is clearly after what happened.
fn next_second() {
    let second = now();
    while now() == second {
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Everything that comes in this time, but for `PING`.
fn all_within(node: &mut Node, wait: Duration) -> Vec<Frame> {
    let until = Instant::now() + wait;
    let mut frames = Vec::new();
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        match node.next(left).unwrap() {
            Came::Frame(frame) if frame.ftype != Kind::Ping.byte() => frames.push(frame),
            Came::Frame(_) | Came::Nothing => {}
            Came::Closed => panic!("the session ended after {frames:?}"),
        }
    }
    frames
}

/// C5 `old_server_gets_no_work`: a server with 0.1.0 is seen and asked for logs, and gets no work and no click,
/// in its own version or in the new one. After its update the work goes out, and the click from before does not.
#[test]
fn old_server_gets_no_work() {
    let world = World::new("old");
    let web = world.enrol("web-1", 1);
    let mut timing = quick();
    timing.idle = Duration::from_secs(30);
    let listener = world.listener(timing);
    next_second();
    let mut node = web.session_of(&world, &listener, 1);
    let id = |n: u32| format!("{n}k2f9qxm4a8b6c3d5e1g0h2j4n");
    for (n, asks, frame) in [
        (1, Asks::Work, work_of(&id(1), 1)),
        (2, Asks::Work, work_of(&id(2), 2)),
        (3, Asks::Click, click("web-1", &id(3))),
        (4, Asks::Read, read_of(&id(4), 1)),
        (5, Asks::Read, read_of(&id(5), 2)),
    ] {
        put(&world, "web-1", &id(n), asks, &frame, now());
    }
    let came = all_within(&mut node, Duration::from_millis(1500));
    assert_eq!(came.len(), 1, "{came:?}");
    assert_eq!(came[0].ftype, Kind::Read.byte());
    assert_eq!(sw_docs::Read::parse(&came[0].parts[0]).unwrap().id, id(4));

    // What it reports is taken as before.
    web.receipt(&mut node, 1, 1);
    assert_eq!(stored(&mut node), (1, 1));
    let report = b"format = starwalk-report\nversion = 1\n".to_vec();
    let signature = web.signed(Namespace::Report, &report);
    node.send(Kind::Report, vec![report, signature]).unwrap();
    node.send(Kind::Ping, Vec::new()).unwrap();
    node.expect(Kind::Pong, SOON).unwrap();
    let names = sw_horizon::files::names(&world.layout.inbox(), 10).unwrap();
    assert_eq!(names.iter().filter(|n| n.contains("-report-")).count(), 1);

    // It has nothing to answer, and no facts to send.
    ack(&mut node, &id(1), WorkStatus::Received, None);
    assert_eq!(bye(&mut node), "bad_format");
    let facts = b"format = starwalk-facts\nversion = 1\n".to_vec();
    let signature = web.signed(Namespace::Report, &facts);
    let facts = vec![facts, signature];
    let mut node = web.session_of(&world, &listener, 1);
    node.send(Kind::Facts, facts.clone()).unwrap();
    assert_eq!(bye(&mut node), "bad_format");

    // Updated: what is written for its version goes out, but for the click.
    next_second();
    let mut node = web.session(&world, &listener);
    let came = all_within(&mut node, Duration::from_millis(1500));
    let kinds: Vec<u8> = came.iter().map(|frame| frame.ftype).collect();
    assert_eq!(kinds, [Kind::Work.byte(), Kind::Read.byte()]);
    assert_eq!(work_id(&came[0]), id(2));
    assert_eq!(Read::parse(&came[1].parts[0]).unwrap().id, id(5));
    node.send(Kind::Facts, facts).unwrap();
    node.send(Kind::Ping, Vec::new()).unwrap();
    node.expect(Kind::Pong, SOON).unwrap();
    let names = sw_horizon::files::names(&world.layout.inbox(), 10).unwrap();
    assert!(names.iter().any(|n| n.contains("-facts-")), "{names:?}");
    listener.stop();
}

/// C5 `click_is_never_sent_twice`: not in the same session, not in the next one, and not after the listener starts
/// again. A click from before the session, or one that is too old, does not go at all.
#[test]
fn click_is_never_sent_twice() {
    let world = World::new("click");
    let web = world.enrol("web-1", 1);
    let mut timing = quick();
    timing.idle = Duration::from_secs(30);
    let id = |n: u32| format!("{n}k2f9qxm4a8b6c3d5e1g0h2j4n");
    let press = |n: u32, queued: u64| {
        let frame = click("web-1", &id(n));
        put(&world, "web-1", &id(n), Asks::Click, &frame, queued);
    };
    let sent = |node: &mut Node| -> Vec<String> {
        all_within(node, Duration::from_millis(1000))
            .iter()
            .filter(|frame| frame.ftype == Kind::Click.byte())
            .map(|frame| Click::parse(&frame.parts[0]).unwrap().id)
            .collect()
    };
    let none: [String; 0] = [];

    let listener = world.listener(timing);
    // Nobody was there when these were clicked.
    press(1, now());
    press(2, now() - outbox::CLICK_LIFE - 1);
    next_second();
    let mut node = web.session(&world, &listener);
    assert_eq!(sent(&mut node), none);
    // Clicked now. A bar on work is none on clicks, and one that says it is from another time does not go.
    press(3, now());
    press(4, now() + outbox::CLICK_LIFE + 60);
    assert_eq!(sent(&mut node), [id(3)]);
    assert_eq!(sent(&mut node), none);

    // Its answer goes to the parse process once. A busy server is not asked again.
    ack(&mut node, &id(3), WorkStatus::Refused, Some("busy"));
    ack(&mut node, &id(3), WorkStatus::Received, None);
    assert_eq!(sent(&mut node), none);
    let answers = |world: &World| {
        let names = sw_horizon::files::names(&world.layout.inbox(), 10).unwrap();
        names.iter().filter(|n| n.contains("-answer-")).count()
    };
    assert_eq!(answers(&world), 1);

    // The connection is lost before the answer.
    press(5, now());
    assert_eq!(sent(&mut node), [id(5)]);
    drop(node);
    let mut node = web.session(&world, &listener);
    assert_eq!(sent(&mut node), none);
    // An answer to a click that this session did not send is not stored.
    ack(&mut node, &id(5), WorkStatus::Received, None);
    assert_eq!(sent(&mut node), none);
    assert_eq!(answers(&world), 1);

    // The listener starts again in the same second, with every file still there.
    next_second();
    press(6, now());
    node.expect(Kind::Click, SOON).unwrap();
    drop(node);
    listener.stop();
    let listener = world.listener(timing);
    let mut node = web.session(&world, &listener);
    assert_eq!(sent(&mut node), none);
    next_second();
    press(7, now());
    assert_eq!(sent(&mut node), [id(7)]);
    listener.stop();
}

fn revoke_node(world: &World, node: &str) {
    world.ask(
        starwalk_horizon_issuer::Door::Root,
        starwalk_horizon_issuer::Who::Root,
        Op::Revoke,
        &Icall {
            kind: Some("node".to_owned()),
            who: Some(node.to_owned()),
            reason: Some("revoked".to_owned()),
            ..Icall::default()
        },
    );
}

/// C7 `denylist_timing`, the node half: cut off within 60 seconds, with the registry left as it was.
#[test]
fn denylist_timing() {
    let world = World::new("deny");
    let web = world.enrol("web-1", 1);
    let timing = Timing::default();
    assert!(timing.denylist + timing.reload + timing.tick < Duration::from_secs(70));
    assert!(timing.denylist <= Duration::from_secs(60), "C7 10");
    let listener = world.listener(quick());
    let mut node = web.session(&world, &listener);
    revoke_node(&world, "web-1");
    let revoked = Instant::now();
    assert_eq!(bye(&mut node), "denied");
    assert!(revoked.elapsed() < Duration::from_secs(5));
    refused(Node::connect(listener.address(), web.config(&world)));
    listener.stop();
}

/// C10 `registry_flow`, the listener's side: a change to the record is seen within 10 seconds.
#[test]
fn registry_flow() {
    let world = World::new("registry");
    assert!(Timing::default().registry <= Duration::from_secs(10));
    let web = world.enrol("web-1", 1);
    let listener = world.listener(quick());

    let mut node = web.session(&world, &listener);
    world.record("web-1", &web.report, RecordState::Revoked);
    assert_eq!(bye(&mut node), "denied");

    world.record("web-1", &web.report, RecordState::Active);
    let mut node = web.session(&world, &listener);
    std::fs::remove_file(world.layout.registry().join("web-1")).unwrap();
    assert_eq!(bye(&mut node), "denied");

    world.record("web-1", &web.report, RecordState::Active);
    let mut node = web.session(&world, &listener);
    std::fs::write(world.layout.registry().join("web-1"), b"damaged").unwrap();
    assert_eq!(bye(&mut node), "denied");
    assert!(matches!(
        registry::look(&world.layout, "web-1"),
        registry::Lookup::Damaged(_)
    ));

    // Enrolled again with another report key: the old key's signatures count no more.
    world.record("web-1", &web.report, RecordState::Active);
    let mut node = web.session(&world, &listener);
    world.record("web-1", &TestKey::new(77).unwrap(), RecordState::Active);
    std::thread::sleep(Duration::from_millis(500));
    web.receipt(&mut node, 3, 1);
    assert_eq!(bye(&mut node), "bad_signature");
    listener.stop();
}

/// C10 `inbox_flow`, the listener's side: at the cap the session ends with `busy`, and nothing is confirmed.
#[test]
fn inbox_flow() {
    let world = World::new("inbox");
    let web = world.enrol("web-1", 1);
    let mut options = starwalk_horizon_agent::Options::new(
        world.layout.clone(),
        "127.0.0.1:0".parse().unwrap(),
        common::quiet,
    );
    options.timing = quick();
    options.inbox_caps = (2, 1 << 20);
    let listener = starwalk_horizon_agent::start(options).unwrap();
    let mut node = web.session(&world, &listener);
    web.receipt(&mut node, 3, 1);
    assert_eq!(stored(&mut node), (3, 1));
    web.receipt(&mut node, 3, 2);
    assert_eq!(stored(&mut node), (3, 2));
    web.receipt(&mut node, 3, 3);
    let frames = node.closed(SOON).unwrap();
    assert!(frames.iter().all(|f| f.ftype != Kind::Stored.byte()));
    let names = held(&world);
    assert_eq!(names.len(), 2);
    // Each file has a name of its own, and reads as the frame that came.
    for name in &names {
        let parsed = inbox::Name::parse(name).unwrap();
        assert_eq!(parsed.node, "web-1");
        let bytes = std::fs::read(world.layout.inbox().join(name)).unwrap();
        assert_eq!(inbox::read_file(&bytes).unwrap().0, inbox::Carries::Receipt);
    }
    listener.stop();
}

/// C7 `listener_renew`, the listener's half: a new pair is used for new connections, with no restart.
#[test]
fn a_new_listener_certificate_is_used_without_a_restart() {
    let world = World::new("identity");
    let web = world.enrol("web-1", 1);
    let listener = world.listener(quick());
    let first = web.session(&world, &listener);
    world.ask(
        starwalk_horizon_issuer::Door::Root,
        starwalk_horizon_issuer::Who::Root,
        Op::ServerCerts,
        &Icall::default(),
    );
    std::thread::sleep(Duration::from_millis(500));
    let second = web.session(&world, &listener);
    assert_ne!(second.server_certificate(), first.server_certificate());
    listener.stop();
}

/// The certificate and key of a person, out of the access package, for the wrong tree test.
fn sw_pkcs12_open(reply: &starwalk_horizon_issuer::Reply) -> (String, Vec<u8>) {
    let passphrase = reply
        .call
        .passphrase
        .as_ref()
        .unwrap()
        .expose_str()
        .unwrap();
    let opened = sw_pkcs12::read(&reply.parts[0], passphrase).unwrap();
    (
        sw_pki::pem_encode("CERTIFICATE", &opened.leaf_cert),
        sw_pki::pem_encode("PRIVATE KEY", &opened.key_pkcs8).into_bytes(),
    )
}

/// Asks for a renewal with the key of `seed`, and gives the certificate if one comes.
fn renewed(
    world: &World,
    listener: &starwalk_horizon_agent::Handle,
    with: &Identity,
    seed: u8,
) -> Option<Identity> {
    let mut node = with.session(world, listener);
    node.send(Kind::Renew, renew_request(&with.name, seed, seed, now()))
        .unwrap();
    // A pong without a certificate before it: the renewal was refused, and the session goes on.
    node.send(Kind::Ping, Vec::new()).unwrap();
    loop {
        let Came::Frame(frame) = node.next(SOON).unwrap() else {
            panic!("the session ended");
        };
        if frame.ftype == Kind::Cert.byte() {
            return Some(Identity {
                name: with.name.clone(),
                certificate: String::from_utf8(frame.parts[0].clone()).unwrap(),
                serial: String::new(),
                key: sw_sig::private_key_pem(&[seed; 32]),
                report: TestKey::new(101).unwrap(),
            });
        }
        if frame.ftype == Kind::Pong.byte() {
            return None;
        }
    }
}

/// Whether a certificate opens a session.
fn opens(world: &World, listener: &starwalk_horizon_agent::Handle, with: &Identity) -> bool {
    let Ok(mut node) = Node::connect(listener.address(), with.config(world)) else {
        return false;
    };
    let _ = node.send(Kind::Hello, vec![hello_text(&with.name, "1")]);
    node.expect(Kind::Welcome, SOON).is_ok()
}

/// What Horizon does for `sw node add --replace`: the old certificates go, and the server gets a new one.
fn enrol_again(world: &World, seed: u8) -> Identity {
    world.ask(
        starwalk_horizon_issuer::Door::Clients,
        starwalk_horizon_issuer::Who::Web,
        Op::Revoke,
        &Icall {
            kind: Some("node".to_owned()),
            who: Some("web-1".to_owned()),
            reason: Some("replaced".to_owned()),
            ..Icall::default()
        },
    );
    world.enrol("web-1", seed)
}

/// Somebody copied the key of a server and renews with it as often as they like. After the server was enrolled
/// again, neither the copy nor anything made with it opens a session.
#[test]
fn copied_certificate_ends_with_replace() {
    let mut world = World::at("copied", now() - 45 * DAY);
    world.serve_issuer();
    let copied = world.enrol("web-1", 1);
    world.clock.advance(41 * DAY);
    let listener = world.listener(quick());
    let mut made = Vec::new();
    // The copy renews once a day. The first renewal with a new certificate is refused, because it is too young.
    for (day, seed) in [60, 61, 62].into_iter().enumerate() {
        let new = renewed(&world, &listener, &copied, seed).expect("a certificate");
        assert!(renewed(&world, &listener, &new, 70).is_none(), "day {day}");
        assert!(
            renewed(&world, &listener, &copied, 71).is_none(),
            "day {day}"
        );
        made.push(new);
        world.clock.advance(DAY);
    }
    world.clock.advance(DAY);
    // Each that was forgotten is cut off already, and the newest two still work.
    std::thread::sleep(Duration::from_millis(500));
    let works: Vec<bool> = made
        .iter()
        .chain([&copied])
        .map(|with| opens(&world, &listener, with))
        .collect();
    assert_eq!(works, [false, false, true, true]);

    let fresh = enrol_again(&world, 2);
    std::thread::sleep(Duration::from_millis(500));
    for old in made.iter().chain([&copied]) {
        assert!(!opens(&world, &listener, old));
    }
    assert!(opens(&world, &listener, &fresh), "at once");
    listener.stop();
}

/// The registry alone keeps out what is older than the enrolment, as after an update from a Horizon that has
/// forgotten a certificate: nothing of it is on the denylist.
#[test]
fn certificate_from_before_the_enrolment_is_refused() {
    let world = World::at("before", now() - 2 * DAY);
    let forgotten = world.certificate("web-1", 1);
    world.clock.advance(301);
    // The record of serials knows nothing of it.
    std::fs::remove_file(world.layout.state.join("issuer/nodes/web-1")).unwrap();
    let fresh = world.enrol("web-1", 2);
    let listener = world.listener(quick());
    assert!(opens(&world, &listener, &fresh));
    let mut node = Node::connect(listener.address(), forgotten.config(&world)).unwrap();
    hello(&mut node, "web-1");
    assert_eq!(bye(&mut node), "denied");
    listener.stop();
}

/// A server asks for a renewal once in a session. When it was refused, the session ends later, so that it asks again.
#[test]
fn refused_renewal_is_asked_again_in_a_new_session() {
    let mut world = World::new("again");
    world.serve_issuer();
    let web = world.enrol("web-1", 1);
    assert!(Timing::default().renew_again > Duration::from_secs(DAY));
    let mut timing = quick();
    timing.renew_again = Duration::from_millis(600);
    let listener = world.listener(timing);
    let mut node = web.session(&world, &listener);
    node.send(Kind::Renew, renew_request("web-1", 60, 60, now()))
        .unwrap();
    assert_eq!(bye(&mut node), "timeout");
    listener.stop();
}
