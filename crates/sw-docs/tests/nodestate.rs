#![cfg(test)]
//! `nodestate_rules` (C10 section 12): every rule and cap of 6.1 at the limit and one over. What
//! needs the policy (a port outside its range), the clock (when an entry is dropped) or the next
//! decision (the `busy` caps, the loss table) is not here.

mod common;

use common::{Cases, Verdict, change, example, example_bytes};
use sw_docs::fuzz::nodestate_parse;
use sw_docs::nodestate::app_user;
use sw_docs::{AppRecord, NodeState, Open, Seen};
use sw_text::Refusal;

fn verdict(text: &str) -> Verdict {
    let state = NodeState::parse(text.as_bytes())?;
    match state.to_bytes() {
        Ok(bytes) if bytes == text.as_bytes() => Ok(()),
        _ => Err(Refusal::Internal),
    }
}

/// The SHA-256 of `shop` and of `blog`, as `shasum -a 256` prints them. Test values for the check
/// of the users: this crate has no hash of its own, and the caller gives one.
const SHOP: [u8; 32] = [
    0x8d, 0x90, 0x01, 0xd3, 0x2c, 0x6a, 0x70, 0x3d, 0x95, 0x92, 0x1a, 0x77, 0x11, 0x50, 0x50, 0xf3,
    0x3d, 0xd8, 0x23, 0xd3, 0xf1, 0x73, 0x0b, 0xd3, 0x52, 0x15, 0xdc, 0xbe, 0xca, 0xd6, 0xdc, 0x20,
];
const BLOG: [u8; 32] = [
    0xde, 0xf5, 0x3e, 0x95, 0xf1, 0xfc, 0x7a, 0x2a, 0xa7, 0xdb, 0xc4, 0x68, 0x5f, 0x28, 0x2f, 0x1e,
    0x3e, 0xa3, 0xb3, 0x64, 0xb0, 0x76, 0x22, 0xe5, 0x8e, 0xdb, 0x15, 0xd2, 0x39, 0xb2, 0x52, 0xb2,
];

fn app(i: usize) -> AppRecord {
    AppRecord {
        name: format!("a{i:03}"),
        environment: "production".to_owned(),
        generation: 1,
        port: Some(u16::try_from(20_000 + i).unwrap()),
        user: format!("swa-{i:016x}"),
        removed: None,
        open: None,
    }
}

fn open(i: usize) -> Open {
    Open {
        id: format!("{i:026}"),
        digest: [u8::try_from(i % 256).unwrap(); 32],
        action: "deploy".to_owned(),
    }
}

fn seen(i: usize) -> Seen {
    Seen {
        id: format!("{i:026}"),
        expires: 1_797_607_000 + i as u64,
    }
}

/// A state with `apps` app records (the first `opened` of them have an open record) and `ids`
/// remembered ids.
fn state(apps: usize, opened: usize, ids: usize) -> NodeState {
    let mut state = NodeState::parse(&example_bytes("internal/nodestate")).unwrap();
    state.apps = (0..apps).map(app).collect();
    for (i, record) in state.apps.iter_mut().enumerate().take(opened) {
        record.open = Some(open(i));
    }
    state.seen = (0..ids).map(seen).collect();
    state
}

fn lines(bytes: &[u8]) -> usize {
    bytes.iter().filter(|b| **b == b'\n').count()
}

/// `total` bytes of lines of 1100 bytes, so that the size and the line gates pass and the parser
/// has to look at the content.
fn long_garbage(total: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut remaining = total;
    while remaining > 1100 {
        out.extend_from_slice(&[vec![b'x'; 1099], vec![b'\n']].concat());
        remaining -= 1100;
    }
    if remaining > 0 {
        out.extend_from_slice(&vec![b'x'; remaining - 1]);
        out.push(b'\n');
    }
    out
}

#[test]
fn nodestate_rules() {
    let good = example("internal/nodestate");
    let mut c = Cases::default();

    // The worked example: 659 bytes, `shop` with its port, user and open record, `blog` removed.
    assert_eq!(good.len(), 659);
    c.accept("the example", verdict(&good));
    let parsed = NodeState::parse(good.as_bytes()).unwrap();
    assert_eq!(
        (
            parsed.node.as_str(),
            parsed.epoch,
            parsed.seq,
            parsed.created
        ),
        ("app-1", 1_797_599_000, 1600, 1_797_599_000)
    );
    assert_eq!(parsed.bundle.map(|(v, d)| (v, d[0])), Some((7, 0x4d)));
    assert_eq!(parsed.quarantine_until, None);
    let names: Vec<&str> = parsed.apps.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["blog", "shop"]);
    let (blog, shop) = (&parsed.apps[0], &parsed.apps[1]);
    assert_eq!(
        (blog.port, blog.removed, blog.open.is_none()),
        (None, Some(1_797_600_100), true)
    );
    assert_eq!(
        (shop.port, shop.generation, shop.removed),
        (Some(20_000), 43, None)
    );
    let open = shop.open.as_ref().unwrap();
    assert_eq!(
        (open.id.as_str(), open.action.as_str()),
        ("4m3k5p7r9t2v4x6z1a3c5e7g9j", "deploy")
    );
    let ids: Vec<&str> = parsed.seen.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        ["4m3k5p7r9t2v4x6z1a3c5e7g9j", "7k2f9qxm4a8b6c3d5e1g0h2j4n"]
    );
    // The users are `swa-` and the first 16 hex characters of the SHA-256 of the name (G11).
    let hash = |name: &[u8]| match name {
        b"shop" => SHOP,
        b"blog" => BLOG,
        _ => [0; 32],
    };
    c.is("the users of the example", parsed.check_users(hash).is_ok());
    c.is(
        "the user of an app is its hash",
        app_user(&SHOP) == "swa-8d9001d32c6a703d" && app_user(&BLOG) == "swa-def53e95f1fc7a2a",
    );
    let wrong = |name: &[u8]| if name == b"shop" { BLOG } else { hash(name) };
    c.is(
        "a user that is another app's hash",
        parsed.check_users(wrong) == Err(Refusal::BadFormat),
    );
    c.is(
        "the fuzz entry on the example",
        nodestate_parse(good.as_bytes()).is_ok(),
    );

    // The bundle keys: both or neither.
    let version_line = "bundle_version = 7\n";
    let digest_line = good
        .lines()
        .find(|l| l.starts_with("bundle_digest = "))
        .unwrap()
        .to_owned()
        + "\n";
    c.refuse(
        "a bundle version without a digest",
        verdict(&change(&good, &digest_line, "")),
        Refusal::BadFormat,
    );
    c.refuse(
        "a bundle digest without a version",
        verdict(&change(&good, version_line, "")),
        Refusal::BadFormat,
    );
    c.accept(
        "no bundle at all",
        verdict(&change(&change(&good, &digest_line, ""), version_line, "")),
    );
    c.accept(
        "a quarantine",
        verdict(&change(
            &good,
            "created = 1797599000\n",
            "quarantine_until = 1797600000\ncreated = 1797599000\n",
        )),
    );
    c.refuse(
        "a quarantine out of order",
        verdict(&change(
            &good,
            "bundle_version = 7\n",
            "quarantine_until = 1797600000\nbundle_version = 7\n",
        )),
        Refusal::BadFormat,
    );

    // Ports: 1024 or more, unique, and none for a removed app.
    for (port, ok) in [
        ("0", false),
        ("1", false),
        ("1023", false),
        ("1024", true),
        ("65535", true),
        ("65536", false),
    ] {
        let text = change(&good, "port = 20000", &format!("port = {port}"));
        let what = format!("port {port}");
        if ok {
            c.accept(&what, verdict(&text))
        } else {
            c.refuse(&what, verdict(&text), Refusal::BadFormat)
        }
    }
    let blog_with_port = change(
        &good,
        "user = swa-def53e95f1fc7a2a\nremoved = 1797600100\n",
        "port = 20001\nuser = swa-def53e95f1fc7a2a\nremoved = 1797600100\n",
    );
    c.refuse(
        "a removed app with a port",
        verdict(&blog_with_port),
        Refusal::BadFormat,
    );
    let same_port = change(
        &good,
        "generation = 9\nuser = swa-def53e95f1fc7a2a\nremoved = 1797600100\n",
        "generation = 9\nport = 20000\nuser = swa-def53e95f1fc7a2a\nremoved = 1797600100\n",
    );
    c.refuse(
        "one port for two apps",
        verdict(&change(&same_port, "removed = 1797600100\n", "")),
        Refusal::BadFormat,
    );
    c.accept(
        "an app without a port that is not removed",
        verdict(&change(&good, "port = 20000\n", "")),
    );

    // The write ahead record: all of it or none of it, and `deploy` or `remove`.
    let open_lines = ["open_id", "open_digest", "open_action"].map(|key| {
        good.lines()
            .find(|l| l.starts_with(key))
            .unwrap()
            .to_owned()
            + "\n"
    });
    for line in &open_lines {
        c.refuse(
            &format!("an open record without {}", line.trim_end()),
            verdict(&change(&good, line, "")),
            Refusal::BadFormat,
        );
    }
    c.accept(
        "no open record",
        verdict(&change(
            &change(&change(&good, &open_lines[0], ""), &open_lines[1], ""),
            &open_lines[2],
            "",
        )),
    );
    for (action, ok) in [
        ("deploy", true),
        ("remove", true),
        ("restart", false),
        ("Deploy", false),
        ("deploy,remove", false),
    ] {
        let text = change(
            &good,
            "open_action = deploy",
            &format!("open_action = {action}"),
        );
        if ok {
            c.accept(&format!("open_action {action}"), verdict(&text))
        } else {
            c.refuse(
                &format!("open_action {action}"),
                verdict(&text),
                Refusal::BadFormat,
            )
        }
    }
    let removed_open = change(
        &good,
        "user = swa-def53e95f1fc7a2a\n",
        &format!("user = swa-def53e95f1fc7a2a\n{}", open_lines.concat()),
    );
    c.refuse(
        "a removed app with an open record",
        verdict(&removed_open),
        Refusal::BadFormat,
    );

    // The user: `swa-` and 16 lowercase hex characters, and no two apps share one.
    for (user, ok) in [
        ("swa-8d9001d32c6a703d", true),
        ("swa-8d9001d32c6a703", false),
        ("swa-8d9001d32c6a703de", false),
        ("swa-8D9001D32C6A703D", false),
        ("swa_8d9001d32c6a703d", false),
        ("root", false),
        ("swa-8d9001d32c6a703g", false),
        ("SWA-8d9001d32c6a703d", false),
    ] {
        let text = change(
            &good,
            "user = swa-8d9001d32c6a703d",
            &format!("user = {user}"),
        );
        let what = format!("user {user}");
        if ok {
            c.accept(&what, verdict(&text))
        } else {
            c.refuse(&what, verdict(&text), Refusal::BadFormat)
        }
    }
    c.refuse(
        "one user for two apps",
        verdict(&change(
            &good,
            "user = swa-def53e95f1fc7a2a",
            "user = swa-8d9001d32c6a703d",
        )),
        Refusal::BadFormat,
    );

    // The sections: names, order, and what a `seen` name is.
    c.refuse(
        "an app named with a capital",
        verdict(&change(&good, "[app blog]", "[app Blog]")),
        Refusal::BadFormat,
    );
    c.refuse(
        "a seen name that is not an id",
        verdict(&change(
            &good,
            "[seen 4m3k5p7r9t2v4x6z1a3c5e7g9j]",
            "[seen shop]",
        )),
        Refusal::BadFormat,
    );
    c.refuse(
        "a seen name with a first character over 7",
        verdict(&change(
            &good,
            "[seen 4m3k5p7r9t2v4x6z1a3c5e7g9j]",
            "[seen 8m3k5p7r9t2v4x6z1a3c5e7g9j]",
        )),
        Refusal::BadFormat,
    );
    c.refuse(
        "apps out of order",
        verdict(&change(&good, "[app blog]", "[app zzz]")),
        Refusal::BadFormat,
    );
    let (seen_a, seen_b) = (
        "[seen 4m3k5p7r9t2v4x6z1a3c5e7g9j]\nexpires = 1797607900\n",
        "[seen 7k2f9qxm4a8b6c3d5e1g0h2j4n]\nexpires = 1797607010\n",
    );
    c.refuse(
        "ids out of order",
        verdict(&change(
            &good,
            &format!("{seen_a}\n{seen_b}"),
            &format!("{seen_b}\n{seen_a}"),
        )),
        Refusal::BadFormat,
    );
    c.refuse(
        "an id twice",
        verdict(&change(
            &good,
            "[seen 7k2f9qxm4a8b6c3d5e1g0h2j4n]",
            "[seen 4m3k5p7r9t2v4x6z1a3c5e7g9j]",
        )),
        Refusal::BadFormat,
    );
    c.refuse(
        "a seen without expires",
        verdict(&change(&good, "expires = 1797607010\n", "")),
        Refusal::BadFormat,
    );
    c.refuse(
        "an app without a generation",
        verdict(&change(&good, "generation = 43\n", "")),
        Refusal::BadFormat,
    );
    c.refuse(
        "a seen before the apps",
        verdict(&change(
            &good,
            "[app blog]",
            "[seen 0m3k5p7r9t2v4x6z1a3c5e7g9j]\nexpires = 1\n\n[app blog]",
        )),
        Refusal::BadFormat,
    );
    c.refuse(
        "another section",
        verdict(&format!("{good}\n[x y]\n")),
        Refusal::BadFormat,
    );
    c.refuse(
        "version 2",
        verdict(&change(&good, "version = 1", "version = 2")),
        Refusal::BadVersion,
    );
    c.refuse(
        "another format",
        verdict(&change(&good, "starwalk-nodestate", "starwalk-nodekey")),
        Refusal::BadVersion,
    );
    c.refuse(
        "a node in capitals",
        verdict(&change(&good, "node = app-1", "node = App-1")),
        Refusal::BadFormat,
    );

    // The caps: 200 app records (a removed one counts) and 250 remembered ids. At the cap, and one
    // over, in the reader and in the writer.
    let at_apps = state(200, 4, 0).to_bytes().unwrap();
    c.accept(
        "200 apps",
        verdict(&String::from_utf8(at_apps.clone()).unwrap()),
    );
    // One empty line before the section, as the one form has it (C1 3.2).
    c.refuse(
        "201 apps",
        verdict(&format!(
            "{}\n{}",
            String::from_utf8(at_apps).unwrap(),
            "[app a200]\nenvironment = production\ngeneration = 1\nuser = swa-00000000000000c8\n"
        )),
        Refusal::TooLarge,
    );
    c.is(
        "201 apps cannot be written",
        state(201, 0, 0).to_bytes() == Err(Refusal::TooLarge),
    );
    let at_seen = state(1, 0, 250).to_bytes().unwrap();
    c.accept(
        "250 ids",
        verdict(&String::from_utf8(at_seen.clone()).unwrap()),
    );
    c.refuse(
        "251 ids",
        verdict(&format!(
            "{}\n[seen {:026}]\nexpires = 1797607250\n",
            String::from_utf8(at_seen).unwrap(),
            250
        )),
        Refusal::TooLarge,
    );
    c.is(
        "251 ids cannot be written",
        state(1, 0, 251).to_bytes() == Err(Refusal::TooLarge),
    );
    let mut removed_ones = state(200, 0, 0);
    for record in &mut removed_ones.apps {
        record.port = None;
        record.removed = Some(1_797_600_000);
    }
    c.accept(
        "200 removed apps count toward the 200",
        verdict(&String::from_utf8(removed_ones.to_bytes().unwrap()).unwrap()),
    );

    // The largest state that the caps allow, with at most 4 open records at once (C2 5): 1971
    // lines, inside the 2048 of C1.
    let mut largest = state(200, 4, 250);
    largest.quarantine_until = Some(99_999_999_999);
    let bytes = largest.to_bytes().unwrap();
    assert_eq!(lines(&bytes), 1971);
    assert!(bytes.len() < 65_536);
    c.accept(
        "the largest state",
        verdict(&String::from_utf8(bytes).unwrap()),
    );

    // The limits of C1 on a state: 2048 lines and 65536 bytes. A state with more open records than
    // the lock rule lets happen reaches them. 2048 lines are read, and 2049 are `too_large`.
    let mut at_lines = state(200, 30, 250);
    at_lines.quarantine_until = None;
    let bytes = at_lines.to_bytes().unwrap();
    assert_eq!(lines(&bytes), 2048);
    c.accept("2048 lines", verdict(&String::from_utf8(bytes).unwrap()));
    at_lines.quarantine_until = Some(1_797_600_000);
    c.is(
        "2049 lines cannot be written",
        at_lines.to_bytes() == Err(Refusal::TooLarge),
    );
    let text_2049 = {
        let mut doc = at_lines.clone();
        doc.quarantine_until = None;
        let mut text = String::from_utf8(doc.to_bytes().unwrap()).unwrap();
        text = change(
            &text,
            "created = ",
            "quarantine_until = 1797600000\ncreated = ",
        );
        text
    };
    c.refuse("2049 lines", verdict(&text_2049), Refusal::TooLarge);
    c.refuse(
        "65536 bytes in long lines are read",
        verdict(&String::from_utf8(long_garbage(65_536)).unwrap()),
        Refusal::BadFormat,
    );
    c.refuse(
        "65537 bytes",
        verdict(&String::from_utf8(long_garbage(65_537)).unwrap()),
        Refusal::TooLarge,
    );

    // The writer holds the rules too.
    let mut broken = parsed.clone();
    broken.apps[1].port = Some(80);
    c.is(
        "a port under 1024 cannot be written",
        broken.to_bytes() == Err(Refusal::BadFormat),
    );
    let mut broken = parsed.clone();
    broken.apps[0].port = Some(20_000);
    c.is(
        "a removed app with a port cannot be written",
        broken.to_bytes() == Err(Refusal::BadFormat),
    );
    let mut broken = parsed.clone();
    broken.apps[1].user = parsed.apps[0].user.clone();
    c.is(
        "a user twice cannot be written",
        broken.to_bytes() == Err(Refusal::BadFormat),
    );
    let mut broken = parsed.clone();
    broken.apps[1].open = Some(Open {
        action: "stop".to_owned(),
        ..open.clone()
    });
    c.is(
        "an open action that is not one cannot be written",
        broken.to_bytes() == Err(Refusal::BadFormat),
    );
    let mut broken = parsed;
    broken.seen[0].id = "shop".to_owned();
    c.is(
        "a remembered id that is not an id cannot be written",
        broken.to_bytes().is_err(),
    );
    c.done();
}
