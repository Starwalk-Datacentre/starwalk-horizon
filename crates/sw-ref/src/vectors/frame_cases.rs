//! The groups about frames and about reading a receipt by position: `frame` (C5 4, with the
//! sender in `<case>.sender`, `node` and `horizon` in version 1, `node-2` and `horizon-2` in version 2), `lframe` (C10 3.2, with the table in `<case>.table`) and
//! `receipt-position` (C10 9.3).

use super::Set;
use crate::examples::{Built, Fixed};
use crate::frames::{
    AGENT_DOOR, AGENT_DOOR_2, ANSWER, ANSWER_2, Frame, ISSUER, LocalType, ROOT_DOOR, ROOT_DOOR_2,
    Sender, WIRE, WIRE_2, WireType, pack, repack, unpack_local, unpack_wire, unpack_wire_2,
};
use crate::internal::receipt_position;
use crate::prim::{hex, sha256};
use crate::text::{Code, Refuse};

fn verdict_of(result: Result<Frame, Refuse>) -> String {
    match result {
        Ok(frame) => match repack(&frame) {
            Some(bytes) => format!("accept sha256:{}", hex(&sha256(&bytes))),
            None => "refuse internal".to_string(),
        },
        Err(e) => format!("refuse {}", e.code.as_str()),
    }
}

/// What a frame case must come out as: accepted, or refused with this code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Want {
    Accept,
    Refuse(Code),
}

fn meets(line: &str, want: Want) -> bool {
    match want {
        Want::Accept => line.starts_with("accept"),
        Want::Refuse(code) => line == format!("refuse {}", code.as_str()),
    }
}

/// The header of a frame that has `count` parts of the given lengths and no body.
fn header(ftype: u8, count: u8, lengths: &[u32]) -> Vec<u8> {
    let mut out = vec![ftype, count];
    for n in lengths {
        out.extend_from_slice(&n.to_be_bytes());
    }
    out
}

/// A frame of `count` parts of one byte each.
fn small(ftype: u8, count: usize) -> Vec<u8> {
    let parts: Vec<&[u8]> = vec![b"x"; count];
    pack(ftype, &parts).unwrap_or_default()
}

/// One type of a table, whichever kind of frame it is.
struct Row {
    code: u8,
    name: String,
    parts: (u8, u8),
    limit: usize,
}

fn rows_of_wire(table: &[WireType]) -> Vec<Row> {
    table
        .iter()
        .map(|t| Row {
            code: t.code,
            name: t.name.to_lowercase(),
            parts: t.parts,
            limit: t.limit,
        })
        .collect()
}

fn rows_of_local(table: &[LocalType]) -> Vec<Row> {
    table
        .iter()
        .map(|t| Row {
            code: t.code,
            name: t.name.to_lowercase(),
            parts: t.parts,
            limit: t.limit,
        })
        .collect()
}

/// What adds one case: its name, the frame, and what the frame must come out as.
type Add<'a> = &'a mut dyn FnMut(&str, Vec<u8>, Want) -> Result<(), String>;

/// A table of local frames: its name, the table, and the table of the other door if there is one.
type Table = (
    &'static str,
    &'static [LocalType],
    Option<&'static [LocalType]>,
);

/// The cases that every type of every table has, whoever may send it. `add` takes the name of the
/// case, the frame, and what it must come out as.
fn type_cases(rows: &[Row], add: Add<'_>) -> Result<(), String> {
    for r in rows {
        let name = &r.name;
        let (lo, hi) = r.parts;
        let count = |n: usize| small(r.code, n);
        add(
            &format!("{name}-parts-{lo}-the-fewest"),
            count(usize::from(lo)),
            Want::Accept,
        )?;
        if hi != lo {
            add(
                &format!("{name}-parts-{hi}-the-most"),
                count(usize::from(hi)),
                Want::Accept,
            )?;
        }
        if lo > 0 {
            add(
                &format!("{name}-parts-{}-too-few", lo - 1),
                count(usize::from(lo - 1)),
                Want::Refuse(Code::BadFormat),
            )?;
        }
        add(
            &format!("{name}-parts-{}-too-many", hi + 1),
            count(usize::from(hi) + 1),
            Want::Refuse(Code::BadFormat),
        )?;
        if hi > 0 {
            // a part of length zero, a byte after the last part, a body one byte short
            let mut zero = header(r.code, lo.max(1), &vec![1; usize::from(lo.max(1))]);
            if let Some(first) = zero.get_mut(2..6) {
                first.copy_from_slice(&0u32.to_be_bytes());
            }
            zero.extend(std::iter::repeat_n(
                b'x',
                usize::from(lo.max(1)).saturating_sub(1),
            ));
            add(
                &format!("{name}-part-of-length-zero"),
                zero,
                Want::Refuse(Code::BadFormat),
            )?;
            add(
                &format!("{name}-byte-after-the-last-part"),
                [count(usize::from(lo.max(1))), b"x".to_vec()].concat(),
                Want::Refuse(Code::BadFormat),
            )?;
            let short = count(usize::from(lo.max(1)));
            add(
                &format!("{name}-body-one-byte-short"),
                short.get(..short.len() - 1).unwrap_or_default().to_vec(),
                Want::Refuse(Code::BadFormat),
            )?;
            add(
                &format!("{name}-header-cut-after-the-count"),
                short.get(..2).unwrap_or_default().to_vec(),
                Want::Refuse(Code::BadFormat),
            )?;
            add(
                &format!("{name}-header-cut-inside-a-length"),
                short.get(..4).unwrap_or_default().to_vec(),
                Want::Refuse(Code::BadFormat),
            )?;
        } else {
            add(
                &format!("{name}-byte-after-the-header"),
                [count(0), b"x".to_vec()].concat(),
                Want::Refuse(Code::BadFormat),
            )?;
        }
        // the limit: the lengths add up to the limit, or to one more. The over-the-limit frames
        // have no body, because nothing past the header is read.
        if hi > 0 && r.limit > 0 {
            let one_part = |n: usize| {
                header(r.code, lo.max(1), &{
                    let mut lengths = vec![1u32; usize::from(lo.max(1))];
                    if let Some(first) = lengths.first_mut() {
                        *first = u32::try_from(n.saturating_sub(usize::from(lo.max(1)) - 1))
                            .unwrap_or(u32::MAX);
                    }
                    lengths
                })
            };
            if r.limit <= 20480 {
                let mut full = one_part(r.limit);
                let body = r.limit;
                full.extend(std::iter::repeat_n(b'x', body));
                add(
                    &format!("{name}-limit-{}-bytes", r.limit),
                    full,
                    Want::Accept,
                )?;
            } else {
                add(
                    &format!("{name}-limit-{}-bytes-with-no-body", r.limit),
                    one_part(r.limit),
                    Want::Refuse(Code::BadFormat),
                )?;
            }
            add(
                &format!("{name}-limit-{}-bytes-is-too-large", r.limit + 1),
                one_part(r.limit + 1),
                Want::Refuse(Code::TooLarge),
            )?;
        }
    }
    Ok(())
}

/// Adds the groups about frames and about the position of a receipt.
///
/// # Errors
///
/// A case that did not come out as it was meant to.
pub fn add_all(set: &mut Set, built: &Built, fixed: &Fixed) -> Result<(), String> {
    let get = |p: &str| built.get(p).map(<[u8]>::to_vec).unwrap_or_default();
    let _ = fixed;
    // ---- C5 frames
    let add_wire = |sender: Sender, label: &str| {
        let who = label.to_string();
        move |set: &mut Set, name: &str, data: Vec<u8>, want: Option<Want>| -> Result<(), String> {
            let line = verdict_of(unpack_wire(&data, sender));
            if let Some(w) = want
                && !meets(&line, w)
            {
                return Err(format!("frame/{name} came out as: {line}"));
            }
            set.add(
                "frame",
                name,
                vec![("in", data), ("sender", format!("{who}\n").into_bytes())],
                &line,
            );
            Ok(())
        }
    };
    let as_node = add_wire(Sender::Node, "node");
    let as_horizon = add_wire(Sender::Horizon, "horizon");
    as_node(
        set,
        "valid-example-hello",
        get("wire/frame-hello.bin"),
        Some(Want::Accept),
    )?;
    as_horizon(
        set,
        "valid-example-work",
        get("wire/frame-work.bin"),
        Some(Want::Accept),
    )?;
    let journal = get("internal/journal.bin");
    as_node(
        set,
        "valid-example-receipt",
        journal
            .get(..2 + 8 + 430 + 310)
            .unwrap_or_default()
            .to_vec(),
        Some(Want::Accept),
    )?;
    as_horizon(
        set,
        "wrong-sender-example-hello-from-horizon",
        get("wire/frame-hello.bin"),
        Some(Want::Refuse(Code::BadFormat)),
    )?;
    as_node(
        set,
        "wrong-sender-example-work-from-the-node",
        get("wire/frame-work.bin"),
        Some(Want::Refuse(Code::BadFormat)),
    )?;
    for (code, name) in [
        (0x00u8, "0x00"),
        (0x06, "0x06"),
        (0x0f, "0x0f"),
        (0x24, "0x24"),
        (0x32, "0x32"),
        (0xff, "0xff"),
    ] {
        as_node(
            set,
            &format!("unknown-type-{name}"),
            small(code, 1),
            Some(Want::Refuse(Code::BadFormat)),
        )?;
    }
    as_node(
        set,
        "nothing",
        Vec::new(),
        Some(Want::Refuse(Code::BadFormat)),
    )?;
    as_node(
        set,
        "one-byte",
        vec![1],
        Some(Want::Refuse(Code::BadFormat)),
    )?;
    as_node(set, "ping-from-the-node", vec![4, 0], Some(Want::Accept))?;
    as_horizon(set, "ping-from-horizon", vec![4, 0], Some(Want::Accept))?;
    as_node(set, "pong-from-the-node", vec![5, 0], Some(Want::Accept))?;
    as_horizon(set, "bye-from-horizon", small(3, 1), Some(Want::Accept))?;
    as_node(set, "bye-from-the-node", small(3, 1), Some(Want::Accept))?;
    // the lengths together are more than 4 GiB, and a single length of 4294967295
    as_node(
        set,
        "lengths-over-4-gib-in-total",
        header(0x20, 2, &[u32::MAX, u32::MAX]),
        Some(Want::Refuse(Code::TooLarge)),
    )?;
    as_node(
        set,
        "one-length-of-4294967295",
        header(0x01, 1, &[u32::MAX]),
        Some(Want::Refuse(Code::TooLarge)),
    )?;
    wire_types(set, &WIRE, unpack_wire, "", "")?;
    wire_types(set, &WIRE_2, unpack_wire_2, "2-", "-2")?;
    for (name, sender, path) in [
        (
            "2-valid-example-hello",
            Sender::Node,
            "wire/frame-hello-2.bin",
        ),
        (
            "2-valid-example-click",
            Sender::Horizon,
            "wire/frame-click.bin",
        ),
        (
            "2-valid-example-workack",
            Sender::Node,
            "wire/frame-workack.bin",
        ),
    ] {
        let data = get(path);
        let line = verdict_of(unpack_wire_2(&data, sender));
        if !meets(&line, Want::Accept) {
            return Err(format!("frame/{name} came out as: {line}"));
        }
        let who = side(sender);
        set.add(
            "frame",
            name,
            vec![("in", data), ("sender", format!("{who}-2\n").into_bytes())],
            &line,
        );
    }

    // ---- C10 local frames
    let tables: [Table; 7] = [
        ("agent", &AGENT_DOOR, Some(&ROOT_DOOR)),
        ("root", &ROOT_DOOR, Some(&AGENT_DOOR)),
        ("answer", &ANSWER, None),
        ("issuer", &ISSUER, None),
        ("agent-2", &AGENT_DOOR_2, Some(&ROOT_DOOR_2)),
        ("root-2", &ROOT_DOOR_2, Some(&AGENT_DOOR_2)),
        ("answer-2", &ANSWER_2, None),
    ];
    for (table_name, table, other) in tables {
        let one = |set: &mut Set, case: &str, data: Vec<u8>, want: Want| -> Result<(), String> {
            let line = verdict_of(unpack_local(&data, table, other));
            if !meets(&line, want) {
                return Err(format!("lframe/{table_name}-{case} came out as: {line}"));
            }
            set.add(
                "lframe",
                &format!("{table_name}-{case}"),
                vec![
                    ("in", data),
                    ("table", format!("{table_name}\n").into_bytes()),
                ],
                &line,
            );
            Ok(())
        };
        let mut pending: Vec<(String, Vec<u8>, Want)> = Vec::new();
        type_cases(&rows_of_local(table), &mut |case, data, want| {
            pending.push((case.to_string(), data, want));
            Ok(())
        })?;
        for (case, data, want) in pending {
            one(set, &case, data, want)?;
        }
        if let Some(other_table) = other {
            for row in other_table {
                one(
                    set,
                    &format!("{}-is-on-the-other-door", row.name.to_lowercase()),
                    small(row.code, usize::from(row.parts.0.max(1))),
                    Want::Refuse(Code::WrongDoor),
                )?;
            }
        }
        one(
            set,
            "unknown-type-0x09",
            small(0x09, 1),
            Want::Refuse(Code::BadFormat),
        )?;
        one(
            set,
            "unknown-type-0x7f",
            small(0x7f, 1),
            Want::Refuse(Code::BadFormat),
        )?;
        one(set, "nothing", Vec::new(), Want::Refuse(Code::BadFormat))?;
    }
    let report_call = get("internal/frame-report.bin");
    let line = verdict_of(unpack_local(&report_call, &AGENT_DOOR, Some(&ROOT_DOOR)));
    set.add(
        "lframe",
        "agent-valid-example-report-call",
        vec![("in", report_call), ("table", b"agent\n".to_vec())],
        &line,
    );
    for (name, path) in [
        ("ok", "internal/frame-ok.bin"),
        ("busy", "internal/frame-busy.bin"),
        ("accepted", "internal/frame-accepted.bin"),
    ] {
        let data = get(path);
        let line = verdict_of(unpack_local(&data, &ANSWER, None));
        set.add(
            "lframe",
            &format!("answer-valid-example-{name}"),
            vec![("in", data), ("table", b"answer\n".to_vec())],
            &line,
        );
    }
    let report = get("internal/frame-report.bin");
    set.add(
        "lframe",
        "root-valid-example-report-call-is-on-the-other-door",
        vec![("in", report.clone()), ("table", b"root\n".to_vec())],
        &verdict_of(unpack_local(&report, &ROOT_DOOR, Some(&AGENT_DOOR))),
    );

    // ---- the position of a receipt
    let position_case = |set: &mut Set,
                         name: &str,
                         data: Vec<u8>,
                         want: Option<(u64, u64)>|
     -> Result<(), String> {
        let line = match receipt_position(&data) {
            Ok((e, r)) => format!("accept epoch={e} rseq={r}"),
            Err(e) => format!("refuse {}", e.code.as_str()),
        };
        let ok = match want {
            Some((e, r)) => line == format!("accept epoch={e} rseq={r}"),
            None => line == "refuse bad_format",
        };
        if !ok {
            return Err(format!("receipt-position/{name} came out as: {line}"));
        }
        set.add("receipt-position", name, vec![("in", data)], &line);
        Ok(())
    };
    let (r1, r2) = (get("wire/receipt1"), get("wire/receipt2"));
    let text = String::from_utf8_lossy(&r2).into_owned();
    position_case(set, "valid-example-receipt1", r1, Some((1_797_599_000, 1)))?;
    position_case(
        set,
        "valid-example-receipt2",
        r2.clone(),
        Some((1_797_599_000, 2)),
    )?;
    let head5 = "format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = 7\nrseq = 3\n";
    position_case(
        set,
        "valid-only-the-five-lines",
        head5.as_bytes().to_vec(),
        Some((7, 3)),
    )?;
    position_case(
        set,
        "valid-zero-and-zero",
        head5
            .replace("epoch = 7", "epoch = 0")
            .replace("rseq = 3", "rseq = 0")
            .into_bytes(),
        Some((0, 0)),
    )?;
    position_case(
        set,
        "valid-largest-numbers",
        head5
            .replace("epoch = 7", "epoch = 4294967295")
            .replace("rseq = 3", "rseq = 4294967295")
            .into_bytes(),
        Some((4_294_967_295, 4_294_967_295)),
    )?;
    position_case(
        set,
        "valid-the-rest-is-not-read",
        format!("{head5}garbage that is not a document\n").into_bytes(),
        Some((7, 3)),
    )?;
    position_case(
        set,
        "valid-the-rest-is-not-text",
        [head5.as_bytes(), b"\xff\x00\xc3\n"].concat(),
        Some((7, 3)),
    )?;
    position_case(
        set,
        "valid-the-node-is-not-read",
        [
            b"format = starwalk-receipt\nversion = 1\nnode = \xe9".as_slice(),
            b"\nepoch = 7\nrseq = 3\n",
        ]
        .concat(),
        Some((7, 3)),
    )?;
    position_case(
        set,
        "epoch-is-not-text",
        [
            b"format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = 7\xe9".as_slice(),
            b"\nrseq = 3\n",
        ]
        .concat(),
        None,
    )?;
    for (name, doc) in [
        (
            "epoch-over-a-uint",
            head5.replace("epoch = 7", "epoch = 4294967296"),
        ),
        (
            "rseq-over-a-uint",
            head5.replace("rseq = 3", "rseq = 4294967296"),
        ),
        (
            "epoch-with-a-leading-zero",
            head5.replace("epoch = 7", "epoch = 07"),
        ),
        (
            "rseq-with-a-leading-zero",
            head5.replace("rseq = 3", "rseq = 03"),
        ),
        ("epoch-empty", head5.replace("epoch = 7", "epoch = ")),
        (
            "epoch-with-a-sign",
            head5.replace("epoch = 7", "epoch = +7"),
        ),
        (
            "epoch-and-rseq-swapped",
            head5.replace("epoch = 7\nrseq = 3", "rseq = 3\nepoch = 7"),
        ),
        ("epoch-missing", head5.replace("epoch = 7\n", "")),
        (
            "another-format",
            head5.replace("starwalk-receipt", "starwalk-report"),
        ),
        ("version-3", head5.replace("version = 1", "version = 3")),
        (
            "node-line-is-another-key",
            head5.replace("node = app-1", "name = app-1"),
        ),
        (
            "node-line-without-the-space",
            head5.replace("node = app-1", "node =app-1"),
        ),
        (
            "two-spaces-after-epoch",
            head5.replace("epoch = 7", "epoch  = 7"),
        ),
        ("no-final-lf", head5.trim_end_matches('\n').to_string()),
        (
            "fewer-than-five-lines",
            "format = starwalk-receipt\nversion = 1\nnode = app-1\nepoch = 7\n".to_string(),
        ),
        ("nothing", String::new()),
        ("an-empty-line-first", format!("\n{head5}")),
        ("crlf", head5.replace('\n', "\r\n")),
        (
            "node-line-so-long-that-line-5-is-past-512-bytes",
            head5.replace("node = app-1", &format!("node = {}", "a".repeat(500))),
        ),
        (
            "the-real-receipt-with-the-lines-moved",
            text.replacen(
                "node = app-1\nepoch = 1797599000\n",
                "epoch = 1797599000\nnode = app-1\n",
                1,
            ),
        ),
    ] {
        position_case(set, name, doc.into_bytes(), None)?;
    }
    // line 5 ends exactly at byte 512, or one byte later
    let fill = |n: usize| {
        format!(
            "format = starwalk-receipt\nversion = 1\nnode = {}\nepoch = 7\nrseq = 3\n",
            "a".repeat(n)
        )
    };
    let base = fill(0).len();
    position_case(
        set,
        "limit-fifth-line-ends-at-byte-512",
        fill(512 - base).into_bytes(),
        Some((7, 3)),
    )?;
    position_case(
        set,
        "limit-fifth-line-ends-at-byte-513",
        fill(513 - base).into_bytes(),
        None,
    )?;
    // version 2 has the same five lines and may be larger
    let head2 = head5.replace("version = 1", "version = 2");
    position_case(set, "version-2", head2.clone().into_bytes(), Some((7, 3)))?;
    position_case(
        set,
        "valid-example-receipt-click",
        get("wire/receipt-click"),
        Some((1_798_100_000, 18)),
    )?;
    for (version, head, most) in [(1, head5, 16384), (2, &head2, 65536)] {
        for (size, want) in [(most, Some((7, 3))), (most + 1, None)] {
            let mut long = head.as_bytes().to_vec();
            long.resize(size - 1, b'x');
            long.push(b'\n');
            let name = format!("limit-version-{version}-of-{size}-bytes");
            position_case(set, &name, long, want)?;
        }
    }
    Ok(())
}

/// What a sender is called in `<case>.sender`.
fn side(sender: Sender) -> &'static str {
    match sender {
        Sender::Horizon => "horizon",
        _ => "node",
    }
}

/// The cases of every type of one version of the agent protocol. `before` and `after` are what the names of its
/// cases and of its senders have more than those of version 1.
fn wire_types(
    set: &mut Set,
    table: &[WireType],
    read: fn(&[u8], Sender) -> Result<Frame, Refuse>,
    before: &str,
    after: &str,
) -> Result<(), String> {
    for r in rows_of_wire(table) {
        // each type from the side that may send it, and from the other
        let sender = table
            .iter()
            .find(|t| t.code == r.code)
            .map_or(Sender::Either, |t| t.from);
        let (ok, other) = match sender {
            Sender::Node => (Sender::Node, Some(Sender::Horizon)),
            Sender::Horizon => (Sender::Horizon, Some(Sender::Node)),
            Sender::Either => (Sender::Node, None),
        };
        let name = r.name.clone();
        let frame = small(r.code, usize::from(r.parts.0.max(1).min(r.parts.1.max(1))));
        if r.parts.1 > 0
            && let Some(other) = other
        {
            let line = verdict_of(read(&frame, other));
            if line != "refuse bad_format" {
                return Err(format!("frame/{before}{name}-from-the-wrong-side: {line}"));
            }
            let who = side(other);
            set.add(
                "frame",
                &format!("{before}{name}-from-the-wrong-side"),
                vec![
                    ("in", frame.clone()),
                    ("sender", format!("{who}{after}\n").into_bytes()),
                ],
                &line,
            );
        }
        let each = |set: &mut Set, case: &str, data: Vec<u8>, want: Want| -> Result<(), String> {
            let (who, line) = (side(ok), verdict_of(read(&data, ok)));
            if !meets(&line, want) {
                return Err(format!("frame/{before}{case} came out as: {line}"));
            }
            set.add(
                "frame",
                &format!("{before}{case}"),
                vec![
                    ("in", data),
                    ("sender", format!("{who}{after}\n").into_bytes()),
                ],
                &line,
            );
            Ok(())
        };
        let mut pending: Vec<(String, Vec<u8>, Want)> = Vec::new();
        type_cases(std::slice::from_ref(&r), &mut |case, data, want| {
            pending.push((case.to_string(), data, want));
            Ok(())
        })?;
        for (case, data, want) in pending {
            each(set, &case, data, want)?;
        }
    }
    Ok(())
}
