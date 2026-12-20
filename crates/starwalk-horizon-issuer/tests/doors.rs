//! The three sockets (contract C10 `issuer_doors`): every operation on each socket for each peer user,
//! allowed and refused, each rate, and the checks of a frame before its call is looked at.
//!
//! One program cannot be four users, so the peer is a stand in that a test can change. The real check, the
//! kernel's `SO_PEERCRED`, is one line on Linux and is run by the Linux machine's tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{
    Fixture, ask, call_for, export_call, init_call, log, node_call, person_call, revoke_node_call,
    revoke_person_call,
};
use starwalk_horizon_issuer::{
    Door, Fail, FixedPeer, Handle, Issuer, Timing, Users, Who, client, serve,
};
use sw_docs::{Icall, Op};
use sw_frame::{ANSWER_ANY, ERROR_TYPE, Frame, OK_TYPE};

const USERS: Users = Users {
    root: 0,
    web: 1001,
    agent: 1002,
    setup: 1003,
};
const NOBODY: u32 = 4242;

fn uid_of(who: Who) -> u32 {
    match who {
        Who::Root => USERS.root,
        Who::Web => USERS.web,
        Who::Agent => USERS.agent,
        Who::Setup => USERS.setup,
    }
}

const WHOS: [Who; 4] = [Who::Root, Who::Web, Who::Agent, Who::Setup];

/// An issuer on its three sockets, in a folder of the test.
struct Running {
    fixture: Fixture,
    handle: Option<Handle>,
    peer: Arc<FixedPeer>,
    dir: PathBuf,
}

impl Running {
    fn start(name: &str) -> Running {
        let fixture = Fixture::new(name);
        let issuer = Arc::new(fixture.ready());
        let dir = fixture.base.join("run");
        std::fs::create_dir_all(&dir).unwrap();
        let sockets: Vec<(Door, UnixListener)> = Door::ALL
            .into_iter()
            .map(|door| (door, UnixListener::bind(dir.join(door.socket())).unwrap()))
            .collect();
        let peer = Arc::new(FixedPeer::new(NOBODY));
        let timing = Timing {
            quiet: Duration::from_millis(600),
            body: Duration::from_millis(600),
            maintain: Duration::from_secs(3600),
        };
        let handle = serve(issuer, USERS, peer.clone(), sockets, timing, log).unwrap();
        Running {
            fixture,
            handle: Some(handle),
            peer,
            dir,
        }
    }

    fn socket(&self, door: Door) -> PathBuf {
        self.dir.join(door.socket())
    }

    fn as_user(&self, uid: u32) {
        self.peer.set(uid);
    }

    fn connect(&self, door: Door) -> UnixStream {
        let stream = UnixStream::connect(self.socket(door)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
    }
}

/// What came back on a raw connection: a frame, or nothing because the issuer closed it.
fn read_answer(stream: &mut UnixStream) -> Option<Frame> {
    sw_frame::read_frame(stream, &ANSWER_ANY).ok()
}

/// The code of an `ERROR` frame.
fn code_of(frame: &Frame) -> String {
    assert_eq!(frame.ftype, ERROR_TYPE);
    sw_docs::ErrorDoc::parse(&frame.parts[0]).unwrap().code
}

fn send_raw(stream: &mut UnixStream, ftype: u8, parts: &[&[u8]]) {
    stream
        .write_all(&sw_frame::pack(ftype, parts).unwrap())
        .unwrap();
}

#[test]
fn issuer_doors() {
    let running = Running::start("doors");

    // Every operation, on every socket, for every user (and one that is nobody's).
    for door in Door::ALL {
        for uid in WHOS.map(uid_of).into_iter().chain([NOBODY]) {
            running.as_user(uid);
            let who = USERS.who(uid);
            for op in Op::ALL {
                let answer = client::call(&running.socket(door), op, &call_for(op));
                match who.filter(|who| door.serves(*who)) {
                    // A user that the socket does not list is closed with no answer.
                    None => assert!(
                        matches!(answer, Err(client::Error::Failed(_))),
                        "{door:?} {uid} {op:?}: {answer:?}"
                    ),
                    Some(who) if !door.may(who, op) => assert_eq!(
                        answer.unwrap_err(),
                        client::Error::Refused {
                            code: "denied".to_owned(),
                            retry: None
                        },
                        "{door:?} {who:?} {op:?}"
                    ),
                    // What it may ask is done, or is refused for a reason of its own, but never `denied`.
                    Some(who) => match answer {
                        Ok(_) => {}
                        Err(client::Error::Refused { code, .. }) => {
                            assert_ne!(code, "denied", "{door:?} {who:?} {op:?}");
                        }
                        Err(other) => panic!("{door:?} {who:?} {op:?}: {other}"),
                    },
                }
            }
        }
    }
}

#[test]
fn the_answers_are_the_ones_of_the_table() {
    let running = Running::start("answers");
    running.as_user(USERS.web);
    let clients = running.socket(Door::Clients);

    let person = client::call(&clients, Op::IssuePerson, &person_call("admin-ops")).unwrap();
    assert_eq!(person.rest.len(), 1);
    assert!(
        person.call.serial.is_some()
            && person.call.digest.is_some()
            && person.call.passphrase.is_some()
    );

    let node = client::call(&clients, Op::IssueNode, &node_call("web-1", 3)).unwrap();
    assert_eq!(node.rest.len(), 1);
    assert!(node.rest[0].starts_with(b"-----BEGIN CERTIFICATE-----\n"));
    assert!(
        node.call.serial.is_some() && node.call.digest.is_none() && node.call.passphrase.is_none()
    );

    let revoked =
        client::call(&clients, Op::Revoke, &revoke_node_call("web-1", "revoked")).unwrap();
    assert!(revoked.rest.is_empty() && revoked.call.keys_set().is_empty());

    running.as_user(USERS.root);
    let keys = client::call(
        &running.socket(Door::Root),
        Op::ExportKeys,
        &export_call("seal"),
    )
    .unwrap();
    assert_eq!(keys.rest.len(), 2);
    assert!(
        keys.rest
            .iter()
            .all(|k| k.starts_with(common::key_open().as_bytes()))
    );
    let certs = client::call(
        &running.socket(Door::Root),
        Op::ServerCerts,
        &Icall::default(),
    )
    .unwrap();
    assert!(certs.rest.is_empty());

    running.as_user(USERS.setup);
    client::call(&running.socket(Door::Setup), Op::Init, &init_call()).unwrap();
}

#[test]
fn the_rates_of_an_hour() {
    let fixture = Fixture::new("rates");
    let issuer = fixture.ready();
    let serial = |n: usize| format!("{n:032x}");
    let rate = |fail: Fail| (fail.code, fail.retry);

    // 10 packages an hour, and a retry that says when.
    for _ in 0..10 {
        ask(
            &issuer,
            Door::Clients,
            Who::Web,
            Op::IssuePerson,
            &person_call("admin-ops"),
        )
        .unwrap();
    }
    fixture.clock.advance(1200);
    let refused = ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssuePerson,
        &person_call("admin-ops"),
    )
    .unwrap_err();
    assert_eq!(rate(refused), ("rate", Some(2400)));
    // The setup socket and the root socket share the count: it is the issuer's, and not the caller's.
    let refused = ask(
        &issuer,
        Door::Root,
        Who::Root,
        Op::IssuePerson,
        &person_call("admin-ops"),
    )
    .unwrap_err();
    assert_eq!(rate(refused), ("rate", Some(2400)));
    fixture.clock.advance(2400);
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::IssuePerson,
        &person_call("admin-ops"),
    )
    .unwrap();

    // 60 node certificates an hour.
    for n in 0..60 {
        ask(
            &issuer,
            Door::Clients,
            Who::Agent,
            Op::IssueNode,
            &node_call("web-1", u8::try_from(n).unwrap()),
        )
        .unwrap();
    }
    let refused = ask(
        &issuer,
        Door::Clients,
        Who::Agent,
        Op::IssueNode,
        &node_call("web-1", 99),
    )
    .unwrap_err();
    assert_eq!(refused.code, "rate");

    // 60 revocations an hour.
    for n in 0..60 {
        ask(
            &issuer,
            Door::Clients,
            Who::Web,
            Op::Revoke,
            &revoke_person_call(&serial(n), "admin-old", "left"),
        )
        .unwrap();
    }
    let refused = ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_person_call(&serial(60), "admin-old", "left"),
    )
    .unwrap_err();
    assert_eq!(refused.code, "rate");
    fixture.clock.advance(3600);
    ask(
        &issuer,
        Door::Clients,
        Who::Web,
        Op::Revoke,
        &revoke_person_call(&serial(60), "admin-old", "left"),
    )
    .unwrap();

    // 10 `init` an hour: setup that is started over again and again does not make keys without end.
    for _ in 0..10 {
        ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap();
    }
    let refused = ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap_err();
    assert_eq!(refused.code, "rate");
    // A refused call is not counted and does not change anything.
    let refused = ask(&issuer, Door::Setup, Who::Setup, Op::Init, &init_call()).unwrap_err();
    assert!(refused.retry.unwrap() > 3000);
}

#[test]
fn a_rate_reaches_the_caller_with_its_retry() {
    let running = Running::start("rate-wire");
    running.as_user(USERS.root);
    let root = running.socket(Door::Root);
    for _ in 0..10 {
        client::call(&root, Op::IssuePerson, &person_call("admin-ops")).unwrap();
    }
    running.fixture.clock.advance(100);
    let refused = client::call(&root, Op::IssuePerson, &person_call("admin-ops")).unwrap_err();
    assert_eq!(
        refused,
        client::Error::Refused {
            code: "rate".to_owned(),
            retry: Some(3500)
        }
    );
}

#[test]
fn a_frame_is_checked_before_its_call_is_read() {
    let running = Running::start("frames");
    running.as_user(USERS.web);
    let valid = |op: Op| call_for(op).to_bytes().unwrap();
    let issue = Op::IssuePerson.type_byte();

    // A type that is no operation, no parts, two parts: `bad_format`, and then the connection is closed.
    for (ftype, parts) in [
        (0x07u8, vec![valid(Op::IssuePerson)]),
        (0x00, vec![valid(Op::IssuePerson)]),
        (0x80, vec![valid(Op::IssuePerson)]),
        (issue, vec![valid(Op::IssuePerson), b"x".to_vec()]),
    ] {
        let mut stream = running.connect(Door::Clients);
        let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
        send_raw(&mut stream, ftype, &refs);
        assert_eq!(
            code_of(&read_answer(&mut stream).unwrap()),
            "bad_format",
            "type {ftype:#x}"
        );
        assert!(
            read_answer(&mut stream).is_none(),
            "the connection is closed"
        );
    }
    let mut stream = running.connect(Door::Clients);
    stream.write_all(&[issue, 0]).unwrap();
    assert_eq!(
        code_of(&read_answer(&mut stream).unwrap()),
        "bad_format",
        "no parts at all"
    );

    // A part of more than 2048 bytes is `too_large`, and the body is not read.
    let mut stream = running.connect(Door::Clients);
    let mut header = vec![issue, 1];
    header.extend_from_slice(&2049u32.to_be_bytes());
    stream.write_all(&header).unwrap();
    assert_eq!(code_of(&read_answer(&mut stream).unwrap()), "too_large");
    // A part of no bytes is `bad_format`.
    let mut stream = running.connect(Door::Clients);
    stream.write_all(&[issue, 1, 0, 0, 0, 0]).unwrap();
    assert_eq!(code_of(&read_answer(&mut stream).unwrap()), "bad_format");
}

#[test]
fn a_call_document_is_checked_against_its_operation() {
    let running = Running::start("calls");
    running.as_user(USERS.web);
    let issue = Op::IssuePerson.type_byte();
    let ask_raw = |ftype: u8, document: &[u8]| -> String {
        let mut stream = running.connect(Door::Clients);
        send_raw(&mut stream, ftype, &[document]);
        let answer = read_answer(&mut stream).unwrap();
        if answer.ftype == OK_TYPE {
            "ok".to_owned()
        } else {
            code_of(&answer)
        }
    };
    let head = "format = starwalk-icall\nversion = 1\n";
    // The right call, and an answer.
    assert_eq!(
        ask_raw(issue, format!("{head}name = admin-ops\n").as_bytes()),
        "ok"
    );
    // A key too many, a key too few, a key that does not belong to the operation, a value of the wrong form.
    for bad in [
        format!("{head}name = admin-ops\nnode = web-1\n"),
        head.to_owned(),
        format!("{head}node = web-1\n"),
        format!("{head}name = Admin\n"),
        format!("{head}name = admin-ops\nname = admin-ops\n"),
        // Not canonical: no final newline, a CR, an empty line at the end, a space around the equals sign.
        format!("{head}name = admin-ops"),
        format!("{head}name = admin-ops\r\n"),
        format!("{head}name = admin-ops\n\n"),
        format!("{head}name=admin-ops\n"),
        // A key that no call document has.
        format!("{head}name = admin-ops\nwho_is_this = x\n"),
    ] {
        assert_eq!(ask_raw(issue, bad.as_bytes()), "bad_format", "{bad:?}");
    }
    // Another format, and another version: C1 7 calls both `bad_version`.
    assert_eq!(
        ask_raw(
            issue,
            b"format = starwalk-hcall\nversion = 1\nname = admin-ops\n"
        ),
        "bad_version"
    );
    assert_eq!(
        ask_raw(
            issue,
            b"format = starwalk-icall\nversion = 2\nname = admin-ops\n"
        ),
        "bad_version"
    );
    // A revoke of a person needs a serial and of a node must not have one.
    let revoke = Op::Revoke.type_byte();
    assert_eq!(
        ask_raw(
            revoke,
            format!("{head}kind = person\nwho = a\nreason = left\n").as_bytes()
        ),
        "bad_format"
    );
    assert_eq!(
        ask_raw(
            revoke,
            format!(
                "{head}serial = {}\nkind = node\nwho = a\nreason = left\n",
                "ab".repeat(16)
            )
            .as_bytes()
        ),
        "bad_format"
    );
    // A reason that C7 10 does not have, and a serial in capitals.
    assert_eq!(
        ask_raw(
            revoke,
            format!(
                "{head}serial = {}\nkind = person\nwho = a\nreason = bored\n",
                "ab".repeat(16)
            )
            .as_bytes()
        ),
        "bad_format"
    );
    assert_eq!(
        ask_raw(
            revoke,
            format!(
                "{head}serial = {}\nkind = person\nwho = a\nreason = left\n",
                "AB".repeat(16)
            )
            .as_bytes()
        ),
        "bad_format"
    );
    // The keys come before who may ask: a refused key is `bad_format` for any caller.
    running.as_user(USERS.agent);
    assert_eq!(
        ask_raw(revoke, format!("{head}kind = person\n").as_bytes()),
        "bad_format"
    );
    assert_eq!(
        ask_raw(
            revoke,
            format!(
                "{head}serial = {}\nkind = person\nwho = a\nreason = left\n",
                "ab".repeat(16)
            )
            .as_bytes()
        ),
        "denied"
    );
}

#[test]
fn one_request_and_its_answer_at_a_time() {
    let running = Running::start("serial");
    running.as_user(USERS.web);
    let issue = Op::IssueNode.type_byte();
    let call = node_call("web-1", 1).to_bytes().unwrap();

    // The same connection serves one request after another.
    let mut stream = running.connect(Door::Clients);
    for _ in 0..3 {
        send_raw(&mut stream, issue, &[&call]);
        assert_eq!(read_answer(&mut stream).unwrap().ftype, OK_TYPE);
    }

    // A second request before the answer closes the connection, and the first is not answered either.
    let mut stream = running.connect(Door::Clients);
    let one = sw_frame::pack(issue, &[&call]).unwrap();
    stream.write_all(&[one.clone(), one].concat()).unwrap();
    assert!(read_answer(&mut stream).is_none());
}

#[test]
fn a_slow_or_silent_caller_is_let_go() {
    let running = Running::start("slow");
    running.as_user(USERS.web);
    let issue = Op::IssueNode.type_byte();
    let call = node_call("web-1", 1).to_bytes().unwrap();
    let wait = |stream: &mut UnixStream| -> Duration {
        let started = Instant::now();
        let mut byte = [0u8; 1];
        assert_eq!(
            stream.read(&mut byte).unwrap_or(0),
            0,
            "closed with no answer"
        );
        started.elapsed()
    };

    // A header and then nothing: the body is due within 600 ms here, 10 seconds on a host.
    let mut stream = running.connect(Door::Clients);
    let one = sw_frame::pack(issue, &[&call]).unwrap();
    stream.write_all(&one[..8]).unwrap();
    let waited = wait(&mut stream);
    assert!(waited < Duration::from_secs(3), "{waited:?}");

    // A body that comes a byte at a time is late as a whole, not only between its bytes.
    let mut stream = running.connect(Door::Clients);
    let started = Instant::now();
    for byte in &one {
        if stream.write_all(&[*byte]).is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    let _ = started;
    let mut sink = [0u8; 1];
    assert_eq!(stream.read(&mut sink).unwrap_or(0), 0);

    // A connection that says nothing at all is closed too.
    let mut stream = running.connect(Door::Clients);
    let waited = wait(&mut stream);
    assert!(waited < Duration::from_secs(3), "{waited:?}");

    // And the issuer still answers.
    let mut stream = running.connect(Door::Clients);
    send_raw(&mut stream, issue, &[&call]);
    assert_eq!(read_answer(&mut stream).unwrap().ftype, OK_TYPE);
}

#[test]
fn more_connections_than_a_socket_serves_are_dropped() {
    let running = Running::start("many");
    running.as_user(USERS.setup);
    // The setup socket serves two at a time. Two quiet connections hold it, and a third is closed unanswered.
    let held: Vec<UnixStream> = (0..2).map(|_| running.connect(Door::Setup)).collect();
    std::thread::sleep(Duration::from_millis(150));
    let mut third = running.connect(Door::Setup);
    let call = person_call("admin-ops").to_bytes().unwrap();
    // The issuer may have closed it already, and then the write fails, which is the same answer.
    let _ = third.write_all(&sw_frame::pack(Op::IssuePerson.type_byte(), &[&call]).unwrap());
    assert!(read_answer(&mut third).is_none());
    drop(held);
    // When they are gone, it serves again.
    std::thread::sleep(Duration::from_millis(900));
    let mut fourth = running.connect(Door::Setup);
    send_raw(&mut fourth, Op::IssuePerson.type_byte(), &[&call]);
    assert_eq!(read_answer(&mut fourth).unwrap().ftype, OK_TYPE);
}

#[test]
fn the_issuer_that_is_not_ready_says_so_on_every_socket() {
    let fixture = Fixture::new("doors-not-ready");
    let issuer: Arc<Issuer> = Arc::new(fixture.start());
    let dir = fixture.base.join("run");
    std::fs::create_dir_all(&dir).unwrap();
    let door = Door::Clients;
    let listener = UnixListener::bind(dir.join(door.socket())).unwrap();
    let peer = Arc::new(FixedPeer::new(USERS.web));
    let handle = serve(
        issuer,
        USERS,
        peer,
        vec![(door, listener)],
        Timing::default(),
        log,
    )
    .unwrap();
    let refused = client::call(
        &dir.join(door.socket()),
        Op::IssuePerson,
        &person_call("admin-ops"),
    )
    .unwrap_err();
    assert_eq!(
        refused,
        client::Error::Refused {
            code: "not_ready".to_owned(),
            retry: None
        }
    );
    handle.stop();
}

/// The kernel names the peer (`SO_PEERCRED`): this program is the user of the connection, and the issuer takes it
/// for the web process because that is what the user list here says it is.
#[cfg(target_os = "linux")]
#[test]
fn the_kernel_names_the_peer() {
    use starwalk_horizon_issuer::SocketPeers;

    let me = rustix::process::getuid().as_raw();
    if me == 0 {
        return;
    }
    let users = Users {
        root: 0,
        web: me,
        agent: me + 1,
        setup: me + 2,
    };
    let fixture = Fixture::new("peercred");
    let issuer = Arc::new(fixture.ready());
    let dir = fixture.base.join("run");
    std::fs::create_dir_all(&dir).unwrap();
    let sockets: Vec<(Door, UnixListener)> = Door::ALL
        .into_iter()
        .map(|door| (door, UnixListener::bind(dir.join(door.socket())).unwrap()))
        .collect();
    let handle = serve(
        issuer,
        users,
        Arc::new(SocketPeers),
        sockets,
        Timing::default(),
        log,
    )
    .unwrap();
    // As the web process: allowed on `issuer.sock`, for what the web process may ask.
    let clients = dir.join(Door::Clients.socket());
    assert!(client::call(&clients, Op::IssuePerson, &person_call("admin-ops")).is_ok());
    let refused = client::call(&clients, Op::ServerCerts, &Icall::default()).unwrap_err();
    assert_eq!(
        refused,
        client::Error::Refused {
            code: "denied".to_owned(),
            retry: None
        }
    );
    // Not the setup user and not root: the other two sockets close the connection with no answer.
    for door in [Door::Setup, Door::Root] {
        let answer = client::call(
            &dir.join(door.socket()),
            Op::IssuePerson,
            &person_call("admin-ops"),
        );
        assert!(
            matches!(answer, Err(client::Error::Failed(_))),
            "{door:?}: {answer:?}"
        );
    }
    handle.stop();
}
