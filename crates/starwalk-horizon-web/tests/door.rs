//! The people door against a scripted TLS client (plan section 5, step 1.4): C7 `serials` and the person half
//! of `denylist_timing`, and the web process's side of C10 `registry_flow` and `outbox_flow`. The certificates
//! and packages come from the real issuer.
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod common;

use std::time::{Duration, Instant};

use common::{Browser, Person, TLS13, Wanted, World, kept_out, let_in, now, sha256};
use starwalk_horizon_issuer as issuer;
use starwalk_horizon_web::{Timing, nodes, queue};
use sw_docs::v2;
use sw_docs::{Icall, Op, Read, Receipt, ReceiptKind};
use sw_frame::{Frame, Kind};
use sw_horizon::outbox::{self, Asks};
use sw_horizon::{Layout, registry};
use sw_store::{ReceiptRow, Role, State, View};
use sw_testkit::TestKey;

#[test]
fn serials() {
    let world = World::at("serials", now() - 400 * 86_400);
    let ended = world.person("admin-old", true);
    world.clock.set_unix(i64::try_from(now()).unwrap() - 5);
    world.root(
        issuer::Door::Root,
        issuer::Who::Root,
        Op::ServerCerts,
        &Icall::default(),
    );
    let ops = world.person("admin-ops", true);
    let unrecorded = world.person("admin-dev", false);
    let gone = world.person("admin-lead", true);
    world
        .people()
        .set_state("admin-lead", State::Revoked, now())
        .unwrap();
    let listed = world.person("admin-two", true);
    world.revoke_serial(&listed.serial, "admin-two");
    // A serial recorded for another certificate: what a thief with the CA key would make, copying it.
    let copied = world.person("admin-six", false);
    let other = world.person("admin-ten", false);
    {
        let mut people = world.people();
        people
            .add("admin-six", Role::Viewer, State::Active, now())
            .unwrap();
        people
            .record(
                &copied.serial,
                &sha256(&other.certificate),
                "admin-six",
                None,
                now(),
            )
            .unwrap();
    }
    let web = world.web(Timing::default());
    let at = web.address();

    assert!(let_in(at, world.client(Some(&ops), TLS13)));
    for (why, person) in [
        ("never recorded", &unrecorded),
        ("a revoked person", &gone),
        ("on the denylist", &listed),
        ("a copied serial", &copied),
        ("an ended certificate", &ended),
    ] {
        assert!(kept_out(at, world.client(Some(person), TLS13)), "{why}");
    }
    assert!(kept_out(at, world.client(None, TLS13)), "no certificate");
    assert!(
        Browser::connect(at, world.client(Some(&ops), &[&rustls::version::TLS12])).is_none(),
        "TLS 1.2"
    );
    // A node's certificate is of the other tree.
    let node_key = sw_sig::Signer::from_seed(&[7; 32]).unwrap();
    let node = world.root(
        issuer::Door::Root,
        issuer::Who::Root,
        Op::IssueNode,
        &Icall {
            node: Some("web-1".to_owned()),
            public_key: Some(node_key.public().clone()),
            ..Icall::default()
        },
    );
    let pem = String::from_utf8(node.parts[0].clone()).unwrap();
    let node = Person {
        certificate: sw_pki::pem_decode(&pem, "CERTIFICATE").unwrap(),
        key: sw_pki::pem_decode(
            &String::from_utf8(sw_sig::private_key_pem(&[7; 32])).unwrap(),
            "PRIVATE KEY",
        )
        .unwrap(),
        serial: node.call.serial.clone().unwrap(),
    };
    assert!(
        kept_out(at, world.client(Some(&node), TLS13)),
        "the wrong tree"
    );

    // The request checks that hyper does not make, and the headers.
    let mut browser = Browser::connect(at, world.client(Some(&ops), TLS13)).unwrap();
    let page = browser.get().unwrap();
    for header in [
        "content-security-policy: default-src 'none'",
        "frame-ancestors 'none'",
        "x-content-type-options: nosniff",
        "cache-control: no-store",
        "strict-transport-security",
    ] {
        assert!(
            page.to_ascii_lowercase().contains(header),
            "{header}: {page}"
        );
    }
    // With no session there is the front door and nothing else.
    let elsewhere = browser
        .ask("GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    assert!(elsewhere.starts_with("HTTP/1.1 303"), "{elsewhere}");
    let chunked = browser
        .ask("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        .unwrap();
    assert!(chunked.starts_with("HTTP/1.1 400"), "{chunked}");
    let mut browser = Browser::connect(at, world.client(Some(&ops), TLS13)).unwrap();
    let unsized_post = browser
        .ask("POST / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .unwrap();
    assert!(unsized_post.starts_with("HTTP/1.1 411"), "{unsized_post}");
    web.stop();
}

/// C7 `denylist_timing`, the person half: cut off within 5 seconds, on a kept connection and on a new one.
#[test]
fn denylist_timing() {
    let timing = Timing::default();
    assert!(timing.reload < Duration::from_secs(5), "C7 10");
    let world = World::new("timing");
    let ops = world.person("admin-ops", true);
    let dev = world.person("admin-dev", true);
    let web = world.web(timing);
    let at = web.address();
    let mut kept = Browser::connect(at, world.client(Some(&ops), TLS13)).unwrap();
    assert!(kept.get().is_some());
    let mut other = Browser::connect(at, world.client(Some(&dev), TLS13)).unwrap();
    assert!(other.get().is_some());

    // As the web process revokes: the person, then their serial. And the denylist alone for the other.
    world
        .people()
        .set_state("admin-ops", State::Revoked, now())
        .unwrap();
    let revoked = Instant::now();
    world.revoke_serial(&dev.serial, "admin-dev");
    assert!(kept.get().is_none(), "the state is read on every request");
    while other.get().is_some() {
        assert!(
            revoked.elapsed() < Duration::from_secs(5),
            "still in after 5 seconds"
        );
        std::thread::sleep(Duration::from_millis(200));
        other = match Browser::connect(at, world.client(Some(&dev), TLS13)) {
            Some(browser) => browser,
            None => break,
        };
    }
    assert!(revoked.elapsed() < Duration::from_secs(5));
    assert!(kept_out(at, world.client(Some(&ops), TLS13)));
    assert!(kept_out(at, world.client(Some(&dev), TLS13)));
    web.stop();
}

/// C10 `registry_flow`, the web process's side: a node enrolled, enrolled again and cut off.
#[test]
fn registry_flow() {
    let mut world = World::new("nodes");
    world.serve_issuer();
    let first = TestKey::new(1).unwrap().software().unwrap();
    let second = TestKey::new(2).unwrap().software().unwrap();
    nodes::enrol(&world.layout, "web-1", first.clone(), "admin-ops", 100).unwrap();
    let registry::Lookup::Active(record) = registry::look(&world.layout, "web-1") else {
        panic!("not enrolled");
    };
    assert_eq!((record.report_key.clone(), record.enrolled), (first, 100));
    nodes::enrol(&world.layout, "web-1", second.clone(), "admin-dev", 200).unwrap();
    let registry::Lookup::Active(record) = registry::look(&world.layout, "web-1") else {
        panic!("not enrolled");
    };
    assert_eq!(
        (record.report_key.clone(), record.enrolled, record.changed),
        (second, 100, 200)
    );
    // The node has a certificate, so that cutting it off lists it.
    let key = sw_sig::Signer::from_seed(&[5; 32]).unwrap();
    let issued = world.root(
        issuer::Door::Root,
        issuer::Who::Root,
        Op::IssueNode,
        &Icall {
            node: Some("web-1".to_owned()),
            public_key: Some(key.public().clone()),
            ..Icall::default()
        },
    );
    nodes::revoke(&world.layout, "web-1", now()).unwrap();
    assert!(matches!(
        registry::look(&world.layout, "web-1"),
        registry::Lookup::Revoked(_)
    ));
    let list = std::fs::read_to_string(world.layout.denylist()).unwrap();
    assert!(
        list.contains(&issued.call.serial.clone().unwrap()),
        "{list}"
    );
    assert!(nodes::revoke(&world.layout, "edge-1", now()).is_err());
}

fn work_frame(id: &str, kind: &str, item: &[u8]) -> Vec<u8> {
    let digest: String = sha256(item).iter().map(|b| format!("{b:02x}")).collect();
    let header = format!(
        "format = starwalk-work\nversion = 2\nkind = {kind}\nid = {id}\ndigest = sha256:{digest}\nsignatures = 1\n"
    );
    Frame::new(
        Kind::Work.byte(),
        vec![header.into_bytes(), item.to_vec(), b"signature".to_vec()],
    )
    .to_bytes()
    .unwrap()
}

fn intent(id: &str, expires: u64) -> Vec<u8> {
    Wanted {
        id,
        node: "web-1",
        app: "shop",
        environment: "staging",
        generation: 1,
        created: expires - 600,
        lasts: 600,
        proposer: "admin-ops",
        reason: "A test",
        image: "registry.example.com/shop",
        file: None,
    }
    .text()
}

/// C10 `outbox_flow`, the web process's side: the removal rules of 9.2.
#[test]
fn outbox_flow() {
    let world = World::new("outbox");
    let layout = &world.layout;
    let at = 1_797_600_000;
    let answered = "1k2f9qxm4a8b6c3d5e1g0h2j4n";
    let waiting = "2k2f9qxm4a8b6c3d5e1g0h2j4n";
    let ended = "3k2f9qxm4a8b6c3d5e1g0h2j4n";
    let bundle = "4k2f9qxm4a8b6c3d5e1g0h2j4n";
    let report = "5k2f9qxm4a8b6c3d5e1g0h2j4n";
    let item = intent(answered, at + 1000);
    for (id, item) in [
        (answered, item.clone()),
        (waiting, intent(waiting, at + 1000)),
        (ended, intent(ended, at - 61)),
    ] {
        outbox::queue(
            layout,
            "web-1",
            id,
            Asks::Work,
            &work_frame(id, "intent", &item),
            at,
        )
        .unwrap();
    }
    outbox::queue(
        layout,
        "web-1",
        bundle,
        Asks::Work,
        &work_frame(bundle, "bundle", b"bundle"),
        at,
    )
    .unwrap();
    let read = Read {
        id: report.to_owned(),
        logs: false,
        app: None,
        lines: None,
        since: None,
    }
    .to_bytes()
    .unwrap();
    let read = Frame::new(Kind::Read.byte(), vec![read])
        .to_bytes()
        .unwrap();
    outbox::queue(layout, "web-1", report, Asks::Read, &read, at).unwrap();
    std::fs::write(
        layout
            .outbox()
            .join("web-1")
            .join(format!("{at:011}-6k2f9qxm4a8b6c3d5e1g0h2j4n.work")),
        b"junk",
    )
    .unwrap();

    let mut view = View::open(&layout.view_db()).unwrap();
    let row = |rseq: u32, reference, item: &[u8; 32], received| {
        view.put_receipt(&ReceiptRow {
            node: "web-1",
            epoch: 1,
            rseq,
            received,
            kind: "intent",
            reference,
            app: None,
            item,
            document: rseq.to_string().as_bytes(),
            signature: b"s",
        })
        .unwrap();
    };
    let mut row = row;
    row(1, Some(answered), &sha256(&item), at + 1);
    let bundle_digest = sha256(b"bundle");
    row(2, None, &bundle_digest, at + 2);
    let queued = |layout: &Layout| -> Vec<String> {
        outbox::list(layout, "web-1")
            .unwrap()
            .into_iter()
            .map(|n| n.id)
            .collect()
    };
    assert_eq!(queue::clean(layout, &view, at + 30).unwrap(), 4);
    assert_eq!(queued(layout), [waiting, report]);
    // A read without an answer goes after 60 seconds.
    assert_eq!(queue::clean(layout, &view, at + 61).unwrap(), 1);
    assert_eq!(queued(layout), [waiting]);
    // A question about an image goes with the answer that has its id.
    let image = v2::wire::Read {
        id: report.to_owned(),
        kind: v2::wire::ReadKind::Image,
        app: None,
        container: None,
        docker: Vec::new(),
        image: Some((
            sw_text::Source {
                registry: "docker.io".to_owned(),
                path: "library/postgres".to_owned(),
            },
            "16".to_owned(),
        )),
        lines: v2::wire::Lines::default(),
    };
    let image = Frame::new(Kind::Read.byte(), vec![image.to_bytes().unwrap()])
        .to_bytes()
        .unwrap();
    outbox::queue(layout, "web-1", report, Asks::Read, &image, at + 70).unwrap();
    view.put_facts("web-1", waiting, at + 71, b"d", b"s")
        .unwrap();
    assert_eq!(queue::clean(layout, &view, at + 72).unwrap(), 0);
    view.put_facts("web-1", report, at + 72, b"d", b"s")
        .unwrap();
    assert_eq!(queue::clean(layout, &view, at + 73).unwrap(), 1);
    // A receipt from before the file was queued does not answer it.
    let again = intent(answered, at + 1000);
    outbox::queue(
        layout,
        "web-1",
        answered,
        Asks::Work,
        &work_frame(answered, "intent", &again),
        at + 100,
    )
    .unwrap();
    assert_eq!(queue::clean(layout, &view, at + 101).unwrap(), 0);
    assert_eq!(queued(layout), [waiting, answered]);

    // A server answers a bundle that it has already decided as a duplicate, with no new receipt.
    // So one from before the file was queued takes it away: not one from before the server was
    // last added, and not a refusal that could end differently.
    let key = TestKey::new(1).unwrap().software().unwrap();
    nodes::enrol(layout, "web-1", key.clone(), "admin-ops", at).unwrap();
    for (rseq, policy, result, code) in [
        (10, "installed", "installed", "ok"),
        (11, "one short", "refused", "not_enough_signers"),
        (12, "old", "refused", "old_version"),
    ] {
        let digest = sha256(policy.as_bytes());
        let document = Receipt {
            node: "web-1".to_owned(),
            epoch: 1,
            rseq,
            prev: [0; 32],
            time: at,
            kind: ReceiptKind::Bundle,
            digest,
            reference: None,
            result: result.to_owned(),
            code: code.to_owned(),
            policy_version: 1,
            app: None,
            generation: None,
            signatures: Vec::new(),
        }
        .to_bytes()
        .unwrap();
        view.put_receipt(&ReceiptRow {
            node: "web-1",
            epoch: 1,
            rseq,
            received: at + 5,
            kind: "bundle",
            reference: None,
            app: None,
            item: &digest,
            document: &document,
            signature: b"s",
        })
        .unwrap();
    }
    let installed = "7a2f9qxm4a8b6c3d5e1g0h2j4n";
    let short = "7b2f9qxm4a8b6c3d5e1g0h2j4n";
    let old = "7c2f9qxm4a8b6c3d5e1g0h2j4n";
    let send = |id: &str, policy: &str, when: u64| {
        let frame = work_frame(id, "bundle", policy.as_bytes());
        outbox::queue(layout, "web-1", id, Asks::Work, &frame, when).unwrap();
    };
    send(installed, "installed", at + 200);
    send(short, "one short", at + 201);
    send(old, "old", at + 202);
    assert_eq!(queue::clean(layout, &view, at + 203).unwrap(), 2);
    assert_eq!(queued(layout), [waiting, answered, short]);
    // Added again, perhaps after it was rebuilt: it is sent the bundle.
    nodes::enrol(layout, "web-1", key, "admin-ops", at + 300).unwrap();
    send(installed, "installed", at + 301);
    assert_eq!(queue::clean(layout, &view, at + 302).unwrap(), 0);
    assert_eq!(queued(layout), [waiting, answered, short, installed]);
}

/// What Horizon 0.1.0 had queued when it was updated: a header of version 1. An approval would be queued again. A
/// policy bundle would not, and must not get lost.
#[test]
fn what_0_1_0_queued_goes_on() {
    let world = World::new("before");
    let layout = &world.layout;
    let at = 1_797_600_000;
    let id = "4k2f9qxm4a8b6c3d5e1g0h2j4n";
    let header = sw_docs::Work {
        kind: sw_docs::WorkKind::Bundle,
        id: id.to_owned(),
        digest: sha256(b"bundle"),
        signatures: 2,
    };
    let rest = [b"bundle".to_vec(), b"one".to_vec(), b"two".to_vec()];
    let mut parts = vec![header.to_bytes().unwrap()];
    parts.extend(rest.clone());
    let frame = Frame::new(Kind::Work.byte(), parts).to_bytes().unwrap();
    let name = outbox::queue(layout, "web-1", id, Asks::Work, &frame, at)
        .unwrap()
        .unwrap();
    let view = View::open(&layout.view_db()).unwrap();
    for _ in 0..2 {
        assert_eq!(queue::clean(layout, &view, at + 30).unwrap(), 0);
        assert_eq!(
            outbox::list(layout, "web-1").unwrap(),
            std::slice::from_ref(&name)
        );
        let frame = outbox::read(layout, "web-1", &name).unwrap().unwrap();
        let new = v2::wire::Work::parse(&frame.parts[0]).unwrap();
        assert_eq!((new.kind, new.id.as_str()), (header.kind, id));
        assert_eq!((new.digest, new.parts.signatures), (header.digest, 2));
        assert_eq!(frame.parts[1..], rest);
    }
}

/// A click goes when its answer is in, or after 120 seconds, answered or not.
#[test]
fn a_click_does_not_stay() {
    let world = World::new("clicks");
    let layout = &world.layout;
    let at = 1_797_600_000;
    let (one, two) = ("1k2f9qxm4a8b6c3d5e1g0h2j4n", "2k2f9qxm4a8b6c3d5e1g0h2j4n");
    let click = Frame::new(Kind::Click.byte(), vec![b"a click".to_vec()]);
    let click = click.to_bytes().unwrap();
    for id in [one, two] {
        outbox::queue(layout, "web-1", id, Asks::Click, &click, at).unwrap();
    }
    let mut view = View::open(&layout.view_db()).unwrap();
    assert_eq!(queue::clean(layout, &view, at + 1).unwrap(), 0);
    let said = sw_store::Answered {
        status: "refused".to_owned(),
        code: Some("busy".to_owned()),
    };
    view.put_answer("web-1", one, at + 1, &said).unwrap();
    // Another server's answer with the same id says nothing about this one.
    view.put_answer("web-2", two, at + 1, &said).unwrap();
    assert_eq!(queue::clean(layout, &view, at + 1).unwrap(), 1);
    assert_eq!(outbox::list(layout, "web-1").unwrap()[0].id, two);
    assert_eq!(queue::clean(layout, &view, at + 120).unwrap(), 0);
    assert_eq!(queue::clean(layout, &view, at + 121).unwrap(), 1);
}
