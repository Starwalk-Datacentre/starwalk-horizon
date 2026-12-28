#![cfg(test)]
//! `internal_examples` (C10 section 12): the files in `examples/internal/` parse and write back to
//! the same bytes, the frames split and pack again to the same bytes, and broken variants of each
//! document are refused with the code that C1 section 7 and C10 give them.
//!
//! The frames are split here with a few lines of test code, because the frame reader of C5 4 is
//! `sw-frame`, which is step 1.2. That step replaces this splitter and adds the bad frames of C10
//! 3.2.

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use common::{Cases, Verdict, change, example, example_bytes};
use sw_docs::fuzz::internal_docs;
use sw_docs::hcall::{Direction, Hcall, Verb};
use sw_docs::icall::{self, Icall, Op};
use sw_docs::{IssuerState, NodeKey, NodeRecord, NodeSerials, NodeState};
use sw_text::Refusal;

/// What each file of `examples/internal/` is.
enum Kind {
    Hcall(Verb),
    Icall(Op, icall::Direction),
    State,
    Key,
    Record,
    Issuer,
    Serials,
    Window,
    /// A frame file, with the number of frames in it.
    Frames(usize),
}

fn files() -> Vec<(&'static str, Kind)> {
    use Kind::{Frames, Hcall, Icall, Issuer, Key, Record, Serials, State, Window};
    use icall::Direction::{Answer, Request};
    vec![
        ("hcall-decide", Hcall(Verb::Decide)),
        ("hcall-logs", Hcall(Verb::Logs)),
        ("hcall-position", Hcall(Verb::Receipts)),
        ("hcall-report", Hcall(Verb::Report)),
        ("icall-export", Icall(Op::ExportKeys, Request)),
        ("icall-init", Icall(Op::Init, Request)),
        ("icall-issued", Icall(Op::IssuePerson, Answer)),
        ("icall-node", Icall(Op::IssueNode, Request)),
        ("icall-person", Icall(Op::IssuePerson, Request)),
        ("icall-revoke", Icall(Op::Revoke, Request)),
        ("icall-revoke-node", Icall(Op::Revoke, Request)),
        ("nodestate", State),
        ("nodekey", Key),
        ("noderecord", Record),
        ("issuerstate", Issuer),
        ("nodeserials", Serials),
        ("window", Window),
        ("frame-accepted.bin", Frames(1)),
        ("frame-busy.bin", Frames(1)),
        ("frame-ok.bin", Frames(1)),
        ("frame-report.bin", Frames(1)),
        ("journal.bin", Frames(2)),
    ]
}

/// One example, read with the parser of its kind and written back.
fn read_back(kind: &Kind, bytes: &[u8]) -> Result<Vec<u8>, Refusal> {
    match kind {
        Kind::Hcall(verb) => {
            let call = Hcall::parse(bytes)?;
            call.check(*verb, Direction::Request)?;
            call.to_bytes()
        }
        Kind::Icall(op, direction) => {
            let call = Icall::parse(bytes)?;
            call.check(*op, *direction)?;
            call.to_bytes()
        }
        Kind::State => NodeState::parse(bytes)?.to_bytes(),
        Kind::Key => NodeKey::parse(bytes)?
            .to_bytes()
            .map(|secret| secret.expose().to_vec()),
        Kind::Record => NodeRecord::parse(bytes)?.to_bytes(),
        Kind::Issuer => IssuerState::parse(bytes)?.to_bytes(),
        Kind::Serials => NodeSerials::parse(bytes)?.to_bytes(),
        Kind::Window => sw_docs::v2::open::Window::parse(bytes)?.to_bytes(),
        Kind::Frames(_) => Err(Refusal::Internal),
    }
}

fn verdict(kind: &Kind, text: &str) -> Verdict {
    match read_back(kind, text.as_bytes()) {
        Ok(bytes) if bytes == text.as_bytes() => Ok(()),
        Ok(_) => Err(Refusal::Internal),
        Err(code) => Err(code),
    }
}

/// The frames of a file: a type byte, a count byte, the lengths as big endian uint32, then the
/// parts (C5 4, C10 3.1). `None` for anything else: a short header, a short body or a part of
/// length zero.
fn split(mut bytes: &[u8]) -> Option<Vec<(u8, Vec<Vec<u8>>)>> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        let [kind, count, rest @ ..] = bytes else {
            return None;
        };
        let mut lengths = Vec::new();
        let mut rest = rest;
        for _ in 0..*count {
            let (length, tail) = rest.split_first_chunk::<4>()?;
            lengths.push(u32::from_be_bytes(*length));
            rest = tail;
        }
        let mut parts = Vec::new();
        for length in lengths {
            let length = usize::try_from(length).ok().filter(|n| *n > 0)?;
            let (part, tail) = rest.split_at_checked(length)?;
            parts.push(part.to_vec());
            rest = tail;
        }
        frames.push((*kind, parts));
        bytes = rest;
    }
    Some(frames)
}

fn pack(frames: &[(u8, Vec<Vec<u8>>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, parts) in frames {
        out.push(*kind);
        out.push(u8::try_from(parts.len()).unwrap());
        for part in parts {
            out.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
        }
        for part in parts {
            out.extend_from_slice(part);
        }
    }
    out
}

/// Every file in the folder is in the table above, so a new example is never skipped.
#[test]
fn internal_examples() {
    let mut c = Cases::default();

    let mut folder = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    folder.push("../../docs/contracts/examples/internal");
    let on_disk: BTreeSet<String> = fs::read_dir(&folder)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let listed: BTreeSet<String> = files().iter().map(|(name, _)| (*name).to_owned()).collect();
    c.is(
        &format!("the folder and the table agree: {on_disk:?} and {listed:?}"),
        on_disk == listed,
    );

    for (name, kind) in files() {
        let path = format!("internal/{name}");
        let bytes = example_bytes(&path);
        match kind {
            Kind::Frames(expected) => {
                let Some(frames) = split(&bytes) else {
                    c.is(&format!("{name} splits"), false);
                    continue;
                };
                c.is(
                    &format!("{name} holds {expected} frames"),
                    frames.len() == expected,
                );
                c.is(&format!("{name} packs again"), pack(&frames) == bytes);
            }
            kind => {
                let text = String::from_utf8(bytes).unwrap();
                c.accept(name, verdict(&kind, &text));
            }
        }
    }

    for name in ["nodekey", "noderecord", "issuerstate", "nodeserials"] {
        let bytes = example_bytes(&format!("internal/{name}"));
        c.is(
            &format!("the fuzz entry on {name}"),
            internal_docs(&bytes).is_ok(),
        );
    }
    frame_contents(&mut c);
    bad_variants(&mut c);
    c.done();
}

/// The parts of the frames: the call documents, the types and the counts of C10 section 10.
fn frame_contents(c: &mut Cases) {
    let report = split(&example_bytes("internal/frame-report.bin")).unwrap();
    c.is(
        "frame-report is a report call",
        report.len() == 1 && report[0].0 == Verb::Report.type_byte(),
    );
    c.is(
        "its one part is the report call",
        report[0].1 == [example_bytes("internal/hcall-report")],
    );

    let ok = split(&example_bytes("internal/frame-ok.bin")).unwrap();
    c.is(
        "frame-ok is OK with three parts",
        ok[0].0 == 0x80 && ok[0].1.len() == 3,
    );
    c.is(
        "its first part is the empty call",
        Hcall::parse(&ok[0].1[0]) == Ok(Hcall::default()),
    );
    c.is(
        "its other parts are the report and its signature",
        ok[0].1[1] == example_bytes("wire/report")
            && ok[0].1[2] == example_bytes("wire/report.sig"),
    );

    let accepted = split(&example_bytes("internal/frame-accepted.bin")).unwrap();
    c.is(
        "frame-accepted is OK with the empty call",
        accepted[0].0 == 0x80
            && accepted[0].1.len() == 1
            && Hcall::parse(&accepted[0].1[0]) == Ok(Hcall::default()),
    );

    let busy = split(&example_bytes("internal/frame-busy.bin")).unwrap();
    c.is(
        "frame-busy is ERROR with the code busy",
        busy[0].0 == 0x81
            && busy[0].1 == [b"format = starwalk-error\nversion = 1\ncode = busy\n".to_vec()],
    );

    let journal = split(&example_bytes("internal/journal.bin")).unwrap();
    for (index, (kind, parts)) in journal.iter().enumerate() {
        let n = index + 1;
        c.is(
            &format!("journal frame {n} is a RECEIPT of two parts"),
            *kind == 0x21 && parts.len() == 2,
        );
        c.is(
            &format!("journal frame {n} holds receipt {n}"),
            parts
                == &[
                    example_bytes(&format!("wire/receipt{n}")),
                    example_bytes(&format!("wire/receipt{n}.sig")),
                ],
        );
    }
}

/// The broken variants of C10 section 13, each with the code of C1 section 7.
fn bad_variants(c: &mut Cases) {
    use Kind::{Hcall as H, Icall as I, Issuer, Key, Record, Serials, State};
    use icall::Direction::Request;

    let bad = Refusal::BadFormat;
    let large = Refusal::TooLarge;
    let version = Refusal::BadVersion;

    let logs = example("internal/hcall-logs");
    c.refuse(
        "hcall: version 2",
        verdict(&H(Verb::Logs), &change(&logs, "version = 1", "version = 2")),
        version,
    );
    c.refuse(
        "hcall: a key missing",
        verdict(&H(Verb::Logs), &change(&logs, "app = shop\n", "")),
        bad,
    );
    c.refuse(
        "hcall: a key that is not the verb's",
        verdict(&H(Verb::Report), &logs),
        bad,
    );
    c.refuse(
        "hcall: an unknown key",
        verdict(&H(Verb::Logs), &format!("{logs}extra = 1\n")),
        bad,
    );
    c.refuse(
        "hcall: lines over 1000",
        verdict(&H(Verb::Logs), &change(&logs, "lines = 3", "lines = 1001")),
        bad,
    );
    c.refuse(
        "hcall: keys out of order",
        verdict(
            &H(Verb::Logs),
            &change(&logs, "app = shop\nlines = 3\n", "lines = 3\napp = shop\n"),
        ),
        bad,
    );
    c.refuse(
        "hcall: over 2048 bytes",
        verdict(&H(Verb::Logs), &format!("{logs}{}", "a = 1\n".repeat(400))),
        large,
    );
    let decide = example("internal/hcall-decide");
    c.refuse(
        "hcall: a kind that is not one",
        verdict(
            &H(Verb::Decide),
            &change(&decide, "kind = intent", "kind = policy"),
        ),
        bad,
    );

    let revoke = example("internal/icall-revoke");
    let revoke_node = example("internal/icall-revoke-node");
    c.refuse(
        "icall: version 2",
        verdict(
            &I(Op::Revoke, Request),
            &change(&revoke, "version = 1", "version = 2"),
        ),
        version,
    );
    c.refuse(
        "icall: a revoke of a person with no serial",
        verdict(
            &I(Op::Revoke, Request),
            &change(&revoke, "serial = 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053\n", ""),
        ),
        bad,
    );
    c.refuse(
        "icall: a revoke of a node with a serial",
        verdict(
            &I(Op::Revoke, Request),
            &change(
                &revoke_node,
                "kind = node",
                "serial = 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053\nkind = node",
            ),
        ),
        bad,
    );
    c.refuse(
        "icall: a serial that is too short",
        verdict(
            &I(Op::Revoke, Request),
            &change(
                &revoke,
                "serial = 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053",
                "serial = 3c7e9a1f",
            ),
        ),
        bad,
    );
    c.refuse(
        "icall: a reason that is not one",
        verdict(
            &I(Op::Revoke, Request),
            &change(&revoke, "reason = revoked", "reason = bored"),
        ),
        bad,
    );
    c.refuse(
        "icall: over 2048 bytes",
        verdict(
            &I(Op::Revoke, Request),
            &format!("{revoke}{}", "a = 1\n".repeat(400)),
        ),
        large,
    );

    let state = example("internal/nodestate");
    c.refuse(
        "nodestate: version 2",
        verdict(&State, &change(&state, "version = 1", "version = 2")),
        version,
    );
    c.refuse(
        "nodestate: an open record that is not whole",
        verdict(&State, &change(&state, "open_action = deploy\n", "")),
        bad,
    );
    c.refuse(
        "nodestate: a removed app with a port",
        verdict(
            &State,
            &change(
                &state,
                "user = swa-def53e95f1fc7a2a\n",
                "port = 20001\nuser = swa-def53e95f1fc7a2a\n",
            ),
        ),
        bad,
    );
    c.refuse("nodestate: sections out of order", verdict(&State, &change(&state, "[seen 4m3k5p7r9t2v4x6z1a3c5e7g9j]\nexpires = 1797607900\n\n[seen 7k2f9qxm4a8b6c3d5e1g0h2j4n]\nexpires = 1797607010\n", "[seen 7k2f9qxm4a8b6c3d5e1g0h2j4n]\nexpires = 1797607010\n\n[seen 4m3k5p7r9t2v4x6z1a3c5e7g9j]\nexpires = 1797607900\n")), bad);
    c.refuse("nodestate: a bundle version with no digest", verdict(&State, &change(&state, "bundle_digest = sha256:4db191be57316c276f719367f74cf28c9583b94d8a511495f411277f2e5932ab\n", "")), bad);

    let key = example("internal/nodekey");
    c.refuse(
        "nodekey: version 2",
        verdict(&Key, &change(&key, "version = 1", "version = 2")),
        version,
    );
    c.refuse(
        "nodekey: a seed that is not hex",
        verdict(&Key, &change(&key, "seed = ", "seed = z")),
        bad,
    );
    c.refuse(
        "nodekey: over 512 bytes",
        verdict(&Key, &format!("{key}{}", "a = 1\n".repeat(100))),
        large,
    );

    let record = example("internal/noderecord");
    c.refuse(
        "noderecord: version 2",
        verdict(&Record, &change(&record, "version = 1", "version = 2")),
        version,
    );
    c.refuse(
        "noderecord: a state that is not one",
        verdict(&Record, &change(&record, "state = active", "state = gone")),
        bad,
    );
    c.refuse(
        "noderecord: a key missing",
        verdict(&Record, &change(&record, "by = ", "bye = ")),
        bad,
    );
    c.refuse(
        "noderecord: over 1024 bytes",
        verdict(&Record, &format!("{record}{}", "a = 1\n".repeat(200))),
        large,
    );

    let issuer = example("internal/issuerstate");
    c.refuse(
        "issuerstate: version 2",
        verdict(&Issuer, &change(&issuer, "version = 1", "version = 2")),
        version,
    );
    c.refuse(
        "issuerstate: an unknown key",
        verdict(&Issuer, &format!("{issuer}extra = 1\n")),
        bad,
    );

    let serials = example("internal/nodeserials");
    c.refuse(
        "nodeserials: version 2",
        verdict(&Serials, &change(&serials, "version = 1", "version = 2")),
        version,
    );
    let previous_line = serials
        .lines()
        .find(|line| line.starts_with("previous = "))
        .unwrap();
    let previous_date = serials
        .lines()
        .find(|line| line.starts_with("previous_issued = "))
        .unwrap();
    let serial_line = serials
        .lines()
        .find(|line| line.starts_with("serial = "))
        .unwrap();
    c.refuse(
        "nodeserials: a previous serial with no date",
        verdict(
            &Serials,
            &change(&serials, &format!("{previous_date}\n"), ""),
        ),
        bad,
    );
    c.refuse(
        "nodeserials: a previous serial equal to the current one",
        verdict(
            &Serials,
            &change(
                &serials,
                previous_line,
                &format!("previous = {}", &serial_line["serial = ".len()..]),
            ),
        ),
        bad,
    );
}
