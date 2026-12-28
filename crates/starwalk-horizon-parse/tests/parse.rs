//! The parse process on inbox files as the listener writes them (C10 12 `inbox_flow`, its parse side).
#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::PathBuf;

use sw_docs::v2::{self, click::Target};
use sw_docs::{Logs, NodeRecord, Receipt, ReceiptKind, RecordState, Report};
use sw_frame::{Frame, Kind};
use sw_horizon::inbox::{Carries, Writer};
use sw_horizon::{Layout, files, registry};
use sw_sig::{Namespace, sha256};
use sw_store::{Point, Step, Usage, View};
use sw_testkit::TestKey;

fn quiet(_: &str) {}

struct World {
    base: PathBuf,
    layout: Layout,
    inbox: Writer,
}

impl World {
    fn new(name: &str) -> World {
        let base = std::env::temp_dir().join(format!("swh-parse-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let layout = Layout::under(&base);
        for folder in ["agent", "inbox", "view"] {
            std::fs::create_dir_all(layout.state.join(folder)).unwrap();
        }
        let inbox = Writer::new(layout.inbox());
        World {
            base,
            layout,
            inbox,
        }
    }

    fn enrol(&self, node: &str, key: &TestKey, state: RecordState) {
        registry::write(
            &self.layout,
            &NodeRecord {
                node: node.to_owned(),
                report_key: key.software().unwrap(),
                state,
                enrolled: 100,
                by: "admin-ops".to_owned(),
                changed: 100,
            },
        )
        .unwrap();
    }

    /// Stores a frame of `node` as the listener does, signed by `key`.
    fn put(
        &self,
        carries: Carries,
        node: &str,
        key: &TestKey,
        document: &[u8],
        body: Option<&[u8]>,
    ) -> String {
        let signature = key.sign_software(Namespace::Report, document).unwrap();
        let mut parts = vec![document.to_vec(), signature];
        parts.extend(body.map(<[u8]>::to_vec));
        let frame = Frame::new(carries.kind().byte(), parts).to_bytes().unwrap();
        self.inbox
            .store(carries, node, &frame, 1_797_600_000)
            .unwrap()
    }

    fn names(&self, folder: &str) -> Vec<String> {
        files::names(&self.layout.inbox().join(folder), 1000).unwrap()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn receipt(node: &str, rseq: u32) -> Vec<u8> {
    Receipt {
        node: node.to_owned(),
        epoch: 1_797_599_000,
        rseq,
        prev: [0; 32],
        time: 1_797_600_000,
        kind: ReceiptKind::Intent,
        digest: [7; 32],
        reference: Some("7k2f9qxm4a8b6c3d5e1g0h2j4n".to_owned()),
        result: "applied".to_owned(),
        code: "ok".to_owned(),
        policy_version: 3,
        app: Some("shop".to_owned()),
        generation: Some(1),
        signatures: Vec::new(),
    }
    .to_bytes()
    .unwrap()
}

fn report(node: &str, seq: u32) -> Vec<u8> {
    Report {
        node: node.to_owned(),
        epoch: 1_797_599_000,
        seq,
        time: 1_797_600_000,
        rseq: 1,
        rdigest: [1; 32],
        agent_version: (0, 1, 0),
        policy_version: 3,
        policy_digest: [2; 32],
        policy_source: "bundle".to_owned(),
        max_validity: Some(3600),
        state: "ok".to_owned(),
        clock_synced: true,
        cert_expires: 1_805_000_000,
        uptime: 100,
        os: "Debian GNU/Linux 13 (trixie)".to_owned(),
        kernel: "6.12.48-amd64".to_owned(),
        arch: "x86_64".to_owned(),
        runtime: "Podman 5.4.2, rootless".to_owned(),
        cpu_percent: 3,
        memory_percent: 40,
        disk_percent: 12,
        apps: Vec::new(),
    }
    .to_bytes()
    .unwrap()
}

#[test]
fn inbox_flow() {
    let world = World::new("flow");
    let web = TestKey::new(1).unwrap();
    world.enrol("web-1", &web, RecordState::Active);

    world.put(Carries::Receipt, "web-1", &web, &receipt("web-1", 1), None);
    // A crash between the file and the position stores one twice.
    world.put(Carries::Receipt, "web-1", &web, &receipt("web-1", 1), None);
    world.put(Carries::Report, "web-1", &web, &report("web-1", 5), None);
    world.put(Carries::Report, "web-1", &web, &report("web-1", 4), None);
    let body = b"one\ntwo\n";
    let logs = Logs {
        node: "web-1".to_owned(),
        id: "6k2f9qxm4a8b6c3d5e1g0h2j4n".to_owned(),
        app: "shop".to_owned(),
        time: 1_797_600_000,
        lines: 2,
        bytes: 8,
        truncated: false,
        body: sha256(body).unwrap(),
    }
    .to_bytes()
    .unwrap();
    world.put(Carries::Logs, "web-1", &web, &logs, Some(body));

    let done = starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    assert_eq!((done.stored, done.set_aside, done.left), (5, 0, 0));
    assert!(world.names("").is_empty());
    let view = View::open_read_only(&world.layout.view_db()).unwrap();
    assert_eq!(view.receipts("web-1").unwrap(), 1);
    assert_eq!(view.report("web-1").unwrap().unwrap().1, report("web-1", 5));
    // The older report, which came later, is in no chart.
    let point = |at| Point {
        at,
        reports: 1,
        usage: Some(Usage {
            cpu: 3,
            memory: 40,
            disk: 12,
        }),
        well: 1,
        bad: 0,
    };
    for (step, at) in [
        (Step::Minute, 1_797_600_000),
        (Step::Quarter, 1_797_599_700),
    ] {
        let points = view.history("web-1", None, step, 0, 1_797_600_000).unwrap();
        assert_eq!(points, [point(at)]);
    }
    assert!(
        view.read_answered("web-1", Some("6k2f9qxm4a8b6c3d5e1g0h2j4n"), 0)
            .unwrap()
    );

    // Files that fail a check go to bad/, and nothing of them is read.
    let other = TestKey::new(2).unwrap();
    world.put(
        Carries::Receipt,
        "web-1",
        &other,
        &receipt("web-1", 2),
        None,
    );
    world.put(Carries::Receipt, "web-1", &web, &receipt("edge-1", 2), None);
    world.put(
        Carries::Report,
        "web-1",
        &web,
        b"format = starwalk-report\nversion = 1\n",
        None,
    );
    world.put(Carries::Report, "db-1", &web, &report("db-1", 1), None);
    let mut broken_logs = body.to_vec();
    broken_logs.push(b'x');
    world.put(Carries::Logs, "web-1", &web, &logs, Some(&broken_logs));
    std::fs::write(world.layout.inbox().join("junk"), b"junk").unwrap();
    let done = starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    assert_eq!(done.set_aside, 6, "{done:?}");
    assert_eq!(world.names("bad").len(), 6);
    assert!(world.names("").is_empty());

    // Another receipt at a place that is taken.
    let mut forged = receipt("web-1", 1);
    let at = forged.windows(7).position(|w| w == b"applied").unwrap();
    forged.splice(at..at + 7, *b"refused");
    world.put(Carries::Receipt, "web-1", &web, &forged, None);
    let done = starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    assert_eq!(done.set_aside, 1);
    let view = View::open_read_only(&world.layout.view_db()).unwrap();
    assert_eq!(view.receipts("web-1").unwrap(), 1);

    // A node that was cut off: what it sent before is still read with its key. A record that cannot be read
    // leaves the file for later.
    world.enrol("web-1", &web, RecordState::Revoked);
    world.put(Carries::Receipt, "web-1", &web, &receipt("web-1", 2), None);
    let done = starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    assert_eq!(done.stored, 1);
    world.put(Carries::Receipt, "web-1", &web, &receipt("web-1", 3), None);
    std::fs::write(world.layout.registry().join("web-1"), b"damaged").unwrap();
    let done = starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    assert_eq!((done.stored, done.left), (0, 1));
    assert_eq!(world.names("").len(), 1);
}

fn vector(name: &str) -> Vec<u8> {
    let vectors = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors");
    std::fs::read(vectors.join(name)).unwrap()
}

/// Servers of both versions side by side: the same tables hold what they say. An answer to a click has no signature,
/// and is one part.
#[test]
fn both_versions_and_answers() {
    let world = World::new("both");
    let (web, app) = (TestKey::new(1).unwrap(), TestKey::new(2).unwrap());
    world.enrol("web-1", &web, RecordState::Active);
    world.enrol("app-1", &app, RecordState::Active);
    world.put(Carries::Report, "web-1", &web, &report("web-1", 5), None);
    world.put(Carries::Receipt, "web-1", &web, &receipt("web-1", 1), None);
    let new = vector("report-2/valid-report.in");
    world.put(Carries::Report, "app-1", &app, &new, None);
    // The journal of an updated server begins with receipts of version 1.
    world.put(Carries::Receipt, "app-1", &app, &receipt("app-1", 1), None);
    for name in ["click", "docker", "signed"] {
        let document = vector(&format!("receipt-2/valid-{name}.in"));
        world.put(Carries::Receipt, "app-1", &app, &document, None);
    }
    let answer = |id: &str, status: &str, more: &str| {
        let text =
            format!("format = starwalk-workack\nversion = 2\nid = {id}\nstatus = {status}\n{more}");
        let frame = Frame::new(Kind::WorkAck.byte(), vec![text.into_bytes()]);
        let frame = frame.to_bytes().unwrap();
        world
            .inbox
            .store(Carries::Answer, "app-1", &frame, 1_797_600_000)
            .unwrap();
    };
    let (one, two) = ("6k2f9qxm4a8b6c3d5e1g0h2j4n", "7k2f9qxm4a8b6c3d5e1g0h2j4n");
    answer(one, "refused", "code = busy\n");
    answer(two, "received", "");
    let done = starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    assert_eq!(
        (done.stored, done.set_aside),
        (9, 0),
        "{:?}",
        world.names("bad")
    );
    let view = View::open_read_only(&world.layout.view_db()).unwrap();
    assert_eq!(view.report("app-1").unwrap().unwrap().1, new);
    assert_eq!(view.report("web-1").unwrap().unwrap().1, report("web-1", 5));
    assert_eq!(view.receipts("app-1").unwrap(), 4);
    // An app uses what its containers use together, and one that somebody stopped is neither well nor bad.
    let of = |app| {
        let points = view
            .history("app-1", app, Step::Minute, 0, 1_797_600_000)
            .unwrap();
        assert_eq!(points.len(), 1, "{app:?}");
        (points[0].usage.unwrap(), points[0].well, points[0].bad)
    };
    let usage = |cpu, memory, disk| Usage { cpu, memory, disk };
    assert_eq!(of(None), (usage(4, 31, 22), 1, 0));
    assert_eq!(of(Some("photos")), (usage(1235, 812, 0), 1, 0));
    assert_eq!(of(Some("shop")), (usage(0, 0, 0), 0, 0));
    let said = view.answer("app-1", one).unwrap().unwrap();
    assert_eq!(
        (said.status.as_str(), said.code.as_deref()),
        ("refused", Some("busy"))
    );
    let said = view.answer("app-1", two).unwrap().unwrap();
    assert_eq!((said.status.as_str(), said.code), ("received", None));
    assert_eq!(view.answer("web-1", one).unwrap(), None);
    drop(view);

    // The first answer stands. One that does not read is set aside, and so are a version that nobody knows, facts
    // without content, and logs with a broken header.
    answer(one, "received", "");
    answer("8k2f9qxm4a8b6c3d5e1g0h2j4n", "maybe", "");
    let unknown = String::from_utf8(new).unwrap();
    let unknown = unknown.replacen("version = 2", "version = 3", 1);
    world.put(Carries::Report, "app-1", &app, unknown.as_bytes(), None);
    let facts = b"format = starwalk-facts\nversion = 1\n";
    world.put(Carries::Facts, "app-1", &app, facts, None);
    let logs = b"format = starwalk-logs\nversion = 2\n";
    world.put(Carries::Logs, "app-1", &app, logs, Some(b"line\n"));
    let done = starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    assert_eq!((done.stored, done.set_aside, done.left), (1, 4, 0));
    let view = View::open_read_only(&world.layout.view_db()).unwrap();
    let said = view.answer("app-1", one).unwrap().unwrap();
    assert_eq!(said.code.as_deref(), Some("busy"));
}

/// What a server found out is kept under its question's id, as it came. Facts that name another server are not.
#[test]
fn facts_are_kept_as_they_came() {
    let world = World::new("facts");
    let app = TestKey::new(2).unwrap();
    let web = TestKey::new(3).unwrap();
    world.enrol("app-1", &app, RecordState::Active);
    world.enrol("web-1", &web, RecordState::Active);
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/vectors/facts/valid-facts-image.in");
    let facts = std::fs::read(path).unwrap();
    let id = "3q8d5n1w7r2t4y6b9c0e2f4g6h";
    world.put(Carries::Facts, "app-1", &app, &facts, None);
    world.put(Carries::Facts, "web-1", &web, &facts, None);
    let done = starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    assert_eq!((done.stored, done.set_aside), (1, 1));
    let view = View::open_read_only(&world.layout.view_db()).unwrap();
    let held = view.facts("app-1", id).unwrap().unwrap();
    assert_eq!(held.document, facts);
    let signed = app.sign_software(Namespace::Report, &facts).unwrap();
    assert_eq!(held.signature, signed);
    assert_eq!(view.facts("web-1", id).unwrap(), None);
}

/// Logs of version 2: each line has its time and its container, and is checked before it is kept.
#[test]
fn logs_with_times() {
    let world = World::new("logs-2");
    let app = TestKey::new(2).unwrap();
    world.enrol("app-1", &app, RecordState::Active);
    let id = |n: u32| format!("{n}k2f9qxm4a8b6c3d5e1g0h2j4n");
    let send = |n: u32, target: Target, container: Option<&str>, body: &[u8]| {
        let logs = v2::logs::Logs {
            node: "app-1".to_owned(),
            id: id(n),
            target,
            container: container.map(str::to_owned),
            failed: false,
            time: 1_797_600_000,
            lines: 2,
            bytes: u32::try_from(body.len()).unwrap(),
            next: None,
            oldest: Some((1_797_500_000, 1)),
            counted: None,
            slots: Vec::new(),
            body: sha256(body).unwrap(),
        };
        world.put(
            Carries::Logs,
            "app-1",
            &app,
            &logs.to_bytes().unwrap(),
            Some(body),
        );
    };
    let shop = || Target::App("shop".to_owned());
    let good = b"1797500000.001 db ready\n1797500001.000 web GET /\n";
    send(1, shop(), None, good);
    let docker = b"1797500000.001 - ready\n1797500001.000 - done\n";
    send(2, Target::Docker([0xab; 32]), None, docker);
    let done = starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    assert_eq!((done.stored, done.set_aside), (2, 0));
    let view = View::open_read_only(&world.layout.view_db()).unwrap();
    let held = view.logs("app-1", "shop").unwrap().unwrap();
    assert_eq!((held.id, held.body), (id(1), good.to_vec()));
    let name = format!("docker:{}", "ab".repeat(32));
    assert_eq!(view.logs("app-1", &name).unwrap().unwrap().id, id(2));
    drop(view);

    // The server signed it, and it is still not what the header says: a line of another container, lines in the
    // wrong order, a line without a time, and a byte that is no text.
    send(3, shop(), Some("web"), good);
    send(
        4,
        shop(),
        None,
        b"1797500001.000 web b\n1797500000.001 db a\n",
    );
    send(5, shop(), None, b"ready\ndone\n");
    send(
        6,
        shop(),
        None,
        b"1797500000.001 db \x1b[2J\n1797500001.000 web b\n",
    );
    let done = starwalk_horizon_parse::run(&world.layout, quiet).unwrap();
    assert_eq!((done.stored, done.set_aside), (0, 4));
    // The lines came long before now, so the second run has deleted them (C6 7.1).
    let view = View::open_read_only(&world.layout.view_db()).unwrap();
    assert_eq!(view.logs("app-1", "shop").unwrap(), None);
    assert_eq!(view.logs("app-1", &name).unwrap(), None);
    let bytes = std::fs::read(world.layout.view_db()).unwrap();
    let kept = bytes.windows(9).any(|w| w == b"web GET /");
    assert!(!kept, "a deleted line is still in the file");
}

#[test]
fn the_inbox_read_entry_holds_on_frames_and_junk() {
    let world = World::new("fuzz");
    let key = TestKey::new(1).unwrap();
    let name = world.put(Carries::Report, "web-1", &key, &report("web-1", 1), None);
    let frame = std::fs::read(world.layout.inbox().join(name)).unwrap();
    for data in [&frame[..], &frame[..frame.len() - 1], b"", b"\x21\x02"] {
        sw_horizon::fuzz::inbox_read(data).unwrap();
    }
    for i in 0..frame.len() {
        let mut changed = frame.clone();
        changed[i] ^= 0x40;
        sw_horizon::fuzz::inbox_read(&changed).unwrap();
    }
    assert_eq!(Kind::of(frame[0]), Some(Kind::Report));
}
