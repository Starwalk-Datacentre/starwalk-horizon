#![cfg(test)]
//! `call_rules` (C10 section 12): every verb and every operation with each key missing, each
//! extra key, and each `reason` that is not allowed. Also the call documents on their own: their
//! limits, their order, their ranges, and the table of type bytes.

mod common;

use common::{Cases, Verdict, change, example, example_bytes};
use sw_docs::fuzz::{hcall_parse, icall_parse};
use sw_docs::hcall::{self, Direction as HDirection, Door};
use sw_docs::icall::{self, Direction as IDirection};
use sw_docs::{Hcall, Icall, Op, Verb};
use sw_text::Refusal;

const HEADER_H: &str = "format = starwalk-hcall\nversion = 1\n";
const HEADER_I: &str = "format = starwalk-icall\nversion = 1\n";

const H_ORDER: [&str; 13] = [
    "kind",
    "id",
    "app",
    "lines",
    "since",
    "digest",
    "epoch",
    "rseq",
    "cert_expires",
    "node",
    "replace",
    "owner",
    "invalid",
];
const I_ORDER: [&str; 11] = [
    "org",
    "address",
    "name",
    "node",
    "public_key",
    "serial",
    "digest",
    "kind",
    "who",
    "reason",
    "passphrase",
];

fn h_sample(key: &str) -> &'static str {
    match key {
        "kind" => "intent",
        "id" => "3q8d5n1w7r2t4y6b9c0e2f4g6h",
        "app" => "shop",
        "lines" => "3",
        "since" => "1797603400",
        "digest" => "sha256:4ab5aa23a53abeef62e9ce7efdee6476f86e60db5ca7f2e86aee9c1c0bcafdfe",
        "epoch" => "1797599000",
        "rseq" => "2",
        "cert_expires" => "1800195000",
        "node" => "app-1",
        "replace" | "owner" => "yes",
        "invalid" => "line 5: a comment",
        other => panic!("no sample for {other}"),
    }
}

fn i_sample(key: &str) -> &'static str {
    match key {
        "org" => "example-org",
        "address" => "10.0.0.5",
        "name" => "admin-ops",
        "node" => "app-3",
        "public_key" => {
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINgl9EwGmrjQGnyKnFuh06N3zHT+Qvh2gKqsQ3NgDBop"
        }
        "serial" => "5c1e7b4d0a93f2e86d1b3c5a7f409a02",
        "digest" => "sha256:b6ace09573ede39a1d4d63c6a0967539b79a36258fc97682a921d4f455af9d89",
        "kind" => "person",
        "who" => "admin-old",
        "reason" => "revoked",
        "passphrase" => "lantern-copper-meadow-quartz-harbor",
        other => panic!("no sample for {other}"),
    }
}

/// A call document with these keys, put in the order of the format.
fn build(header: &str, order: &[&str], pairs: &[(&str, &str)]) -> String {
    let mut sorted: Vec<&(&str, &str)> = pairs.iter().collect();
    sorted.sort_by_key(|(key, _)| order.iter().position(|k| k == key).unwrap());
    let mut text = header.to_owned();
    for (key, value) in sorted {
        text.push_str(&format!("{key} = {value}\n"));
    }
    text
}

fn h_verdict(text: &str, verb: Verb, direction: HDirection) -> Verdict {
    let call = Hcall::parse(text.as_bytes())?;
    call.check(verb, direction)?;
    match call.to_bytes() {
        Ok(bytes) if bytes == text.as_bytes() => Ok(()),
        _ => Err(Refusal::Internal),
    }
}

fn i_verdict(text: &str, op: Op, direction: IDirection) -> Verdict {
    let call = Icall::parse(text.as_bytes())?;
    call.check(op, direction)?;
    match call.to_bytes() {
        Ok(bytes) if bytes == text.as_bytes() => Ok(()),
        _ => Err(Refusal::Internal),
    }
}

#[test]
fn call_rules() {
    let mut c = Cases::default();

    // ---- the helper's verbs ----
    for verb in Verb::ALL {
        for direction in [HDirection::Request, HDirection::Answer] {
            let (required, optional) = verb.keys(direction);
            let name = format!("{} {direction:?}", verb.name());
            let text = |keys: &[&str]| {
                let pairs: Vec<(&str, &str)> = keys.iter().map(|k| (*k, h_sample(k))).collect();
                build(HEADER_H, &H_ORDER, &pairs)
            };

            // The keys of its row, and nothing else.
            c.accept(
                &format!("{name}: its keys"),
                h_verdict(&text(required), verb, direction),
            );
            for key in optional {
                let mut keys = required.to_vec();
                keys.push(key);
                c.accept(
                    &format!("{name}: with {key}"),
                    h_verdict(&text(&keys), verb, direction),
                );
            }
            let mut all = required.to_vec();
            all.extend_from_slice(optional);
            c.accept(
                &format!("{name}: with every optional key"),
                h_verdict(&text(&all), verb, direction),
            );
            // Each required key missing.
            for key in required {
                let keys: Vec<&str> = all.iter().copied().filter(|k| k != key).collect();
                c.refuse(
                    &format!("{name}: {key} missing"),
                    h_verdict(&text(&keys), verb, direction),
                    Refusal::BadFormat,
                );
            }
            // Each extra key: every key of the format that the row does not name.
            for key in H_ORDER.iter().filter(|k| !all.contains(k)) {
                let mut keys = all.clone();
                keys.push(key);
                c.refuse(
                    &format!("{name}: extra {key}"),
                    h_verdict(&text(&keys), verb, direction),
                    Refusal::BadFormat,
                );
            }
        }
    }
    // The answers carry no key, except the answer to `receipts`.
    for verb in Verb::ALL {
        let keys = verb.keys(HDirection::Answer).0;
        c.is(
            &format!("{}: answer keys", verb.name()),
            (verb == Verb::Receipts) == !keys.is_empty(),
        );
    }
    // The `kind` of a `decide` is `intent` or `bundle`.
    let decide = |kind: &str| build(HEADER_H, &H_ORDER, &[("kind", kind)]);
    for kind in ["intent", "bundle"] {
        c.accept(
            &format!("decide {kind}"),
            h_verdict(&decide(kind), Verb::Decide, HDirection::Request),
        );
    }
    for kind in [
        "report", "logs", "receipt", "Intent", "bundles", "intent_", "a",
    ] {
        c.refuse(
            &format!("decide {kind}"),
            h_verdict(&decide(kind), Verb::Decide, HDirection::Request),
            Refusal::BadFormat,
        );
    }
    // `lines` is 1 to 1000 whatever the verb.
    for (lines, ok) in [
        ("0", false),
        ("1", true),
        ("1000", true),
        ("1001", false),
        ("01", false),
        ("4294967295", false),
    ] {
        let text = build(
            HEADER_H,
            &H_ORDER,
            &[("id", h_sample("id")), ("app", "shop"), ("lines", lines)],
        );
        let got = h_verdict(&text, Verb::Logs, HDirection::Request);
        if ok {
            c.accept(&format!("lines {lines}"), got)
        } else {
            c.refuse(&format!("lines {lines}"), got, Refusal::BadFormat)
        }
    }
    // `epoch` and `rseq` are 0 and 0 when the agent has no receipt.
    let position = build(HEADER_H, &H_ORDER, &[("epoch", "0"), ("rseq", "0")]);
    c.accept(
        "receipts 0 and 0",
        h_verdict(&position, Verb::Receipts, HDirection::Request),
    );

    // The doors, the type bytes and the names.
    for verb in Verb::ALL {
        c.is(
            &format!("{}: type byte", verb.name()),
            Verb::from_type(verb.type_byte()) == Some(verb),
        );
        let door = if verb.type_byte() < 0x10 {
            Door::Agent
        } else {
            Door::Root
        };
        c.is(&format!("{}: door", verb.name()), verb.door() == door);
    }
    let agent: Vec<&str> = Verb::ALL
        .iter()
        .filter(|v| v.door() == Door::Agent)
        .map(|v| v.name())
        .collect();
    c.is(
        "the agent door",
        agent == ["decide", "find", "receipts", "report", "logs"],
    );
    for byte in [0x00u8, 0x06, 0x10, 0x16, 0x7f, 0x80, 0x81, 0xff] {
        c.is(
            &format!("{byte:#04x} is no verb"),
            Verb::from_type(byte).is_none(),
        );
    }

    // ---- the issuer's operations ----
    for op in Op::ALL {
        for direction in [IDirection::Request, IDirection::Answer] {
            let name = format!("{} {direction:?}", op.name());
            let base = op.required(direction);
            // `revoke` is tried for a person and for a node. The other operations once.
            let kinds: &[Option<&str>] = if (op, direction) == (Op::Revoke, IDirection::Request) {
                &[Some("person"), Some("node")]
            } else {
                &[None]
            };
            for kind in kinds {
                let mut required: Vec<&str> = base.to_vec();
                if *kind == Some("person") {
                    required.push("serial");
                }
                let value = |key: &str| -> &'static str {
                    match (key, kind, op) {
                        ("kind", Some(k), _) => {
                            if *k == "person" {
                                "person"
                            } else {
                                "node"
                            }
                        }
                        ("reason", _, Op::ExportKeys) => "seal",
                        (key, _, _) => i_sample(key),
                    }
                };
                let text = |keys: &[&str]| {
                    let pairs: Vec<(&str, &str)> = keys.iter().map(|k| (*k, value(k))).collect();
                    build(HEADER_I, &I_ORDER, &pairs)
                };
                let name = format!(
                    "{name}{}",
                    kind.map(|k| format!(" ({k})")).unwrap_or_default()
                );
                c.accept(
                    &format!("{name}: its keys"),
                    i_verdict(&text(&required), op, direction),
                );
                for key in &required {
                    // A key of a `revoke` that is missing. `kind` is needed to tell which `serial`.
                    let keys: Vec<&str> = required.iter().copied().filter(|k| k != key).collect();
                    c.refuse(
                        &format!("{name}: {key} missing"),
                        i_verdict(&text(&keys), op, direction),
                        Refusal::BadFormat,
                    );
                }
                for key in I_ORDER.iter().filter(|k| !required.contains(k)) {
                    let mut keys = required.clone();
                    keys.push(key);
                    let got = i_verdict(&text(&keys), op, direction);
                    // A renewal names the certificate that asks (C10 8).
                    if (op, direction, *key) == (Op::IssueNode, IDirection::Request, "serial") {
                        c.accept(&format!("{name}: with {key}"), got);
                    } else {
                        c.refuse(&format!("{name}: extra {key}"), got, Refusal::BadFormat);
                    }
                }
            }
        }
    }
    // The reasons that are not allowed.
    let revoke = |reason: &str| {
        build(
            HEADER_I,
            &I_ORDER,
            &[
                ("serial", i_sample("serial")),
                ("kind", "person"),
                ("who", "admin-old"),
                ("reason", reason),
            ],
        )
    };
    for reason in icall::REVOKE_REASONS {
        c.accept(
            &format!("revoke {reason}"),
            i_verdict(&revoke(reason), Op::Revoke, IDirection::Request),
        );
    }
    for reason in [
        "seal", "backup", "Revoked", "expired", "gone", "revoke", "left_", "a",
    ] {
        c.refuse(
            &format!("revoke {reason}"),
            i_verdict(&revoke(reason), Op::Revoke, IDirection::Request),
            Refusal::BadFormat,
        );
    }
    let export = |reason: &str| build(HEADER_I, &I_ORDER, &[("reason", reason)]);
    for reason in icall::EXPORT_REASONS {
        c.accept(
            &format!("export-keys {reason}"),
            i_verdict(&export(reason), Op::ExportKeys, IDirection::Request),
        );
    }
    for reason in [
        "revoked",
        "replaced",
        "lost",
        "left",
        "recovered",
        "Seal",
        "backups",
        "seal_",
        "restore",
    ] {
        c.refuse(
            &format!("export-keys {reason}"),
            i_verdict(&export(reason), Op::ExportKeys, IDirection::Request),
            Refusal::BadFormat,
        );
    }
    // A revoke of a person carries the serial, and a revoke of a node carries none.
    let person_no_serial = build(
        HEADER_I,
        &I_ORDER,
        &[
            ("kind", "person"),
            ("who", "admin-old"),
            ("reason", "revoked"),
        ],
    );
    c.refuse(
        "revoke of a person without a serial",
        i_verdict(&person_no_serial, Op::Revoke, IDirection::Request),
        Refusal::BadFormat,
    );
    let node_with_serial = build(
        HEADER_I,
        &I_ORDER,
        &[
            ("serial", i_sample("serial")),
            ("kind", "node"),
            ("who", "app-2"),
            ("reason", "revoked"),
        ],
    );
    c.refuse(
        "revoke of a node with a serial",
        i_verdict(&node_with_serial, Op::Revoke, IDirection::Request),
        Refusal::BadFormat,
    );
    let no_kind = build(
        HEADER_I,
        &I_ORDER,
        &[("who", "app-2"), ("reason", "revoked")],
    );
    c.refuse(
        "revoke without a kind",
        i_verdict(&no_kind, Op::Revoke, IDirection::Request),
        Refusal::BadFormat,
    );
    for kind in ["group", "Person", "persons", "a"] {
        let text = build(
            HEADER_I,
            &I_ORDER,
            &[("kind", kind), ("who", "app-2"), ("reason", "revoked")],
        );
        c.refuse(
            &format!("kind {kind}"),
            i_verdict(&text, Op::Revoke, IDirection::Request),
            Refusal::BadFormat,
        );
    }
    // The forms of the values: a serial is 32 lowercase hex characters, and the key of a node is a
    // software key.
    for serial in [
        "5c1e7b4d0a93f2e86d1b3c5a7f40",
        "5c1e7b4d0a93f2e86d1b3c5a7f409a022",
        "5C1E7B4D0A93F2E86D1B3C5A7F409A02",
        "5c1e7b4d0a93f2e86d1b3c5a7f409a0g",
        "5c1e7b4d0a93f2e86d1b3c5a7f409a0-",
    ] {
        let text = build(
            HEADER_I,
            &I_ORDER,
            &[
                ("serial", serial),
                ("kind", "person"),
                ("who", "admin-old"),
                ("reason", "revoked"),
            ],
        );
        c.refuse(
            &format!("serial {serial}"),
            i_verdict(&text, Op::Revoke, IDirection::Request),
            Refusal::BadFormat,
        );
    }
    let hardware = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGYaYlf5Fn5PmI+TgRayFXdFzUHP5rGD2q0KEKcO+ckrAAAABHNzaDo=";
    let node_key = build(
        HEADER_I,
        &I_ORDER,
        &[("node", "app-3"), ("public_key", hardware)],
    );
    c.refuse(
        "issue-node with a hardware key",
        i_verdict(&node_key, Op::IssueNode, IDirection::Request),
        Refusal::BadFormat,
    );
    let org = |value: &str| {
        build(
            HEADER_I,
            &I_ORDER,
            &[("org", value), ("address", "10.0.0.5")],
        )
    };
    c.accept(
        "org of 200 characters",
        i_verdict(&org(&"o".repeat(200)), Op::Init, IDirection::Request),
    );
    c.refuse(
        "org of 201 characters",
        i_verdict(&org(&"o".repeat(201)), Op::Init, IDirection::Request),
        Refusal::BadFormat,
    );
    c.refuse(
        "an address that is a name with capitals",
        i_verdict(
            &build(
                HEADER_I,
                &I_ORDER,
                &[("org", "x"), ("address", "Example.COM")],
            ),
            Op::Init,
            IDirection::Request,
        ),
        Refusal::BadFormat,
    );
    // The type bytes and the names.
    for op in Op::ALL {
        c.is(
            &format!("{}: type byte", op.name()),
            Op::from_type(op.type_byte()) == Some(op),
        );
    }
    let names: Vec<&str> = Op::ALL.iter().map(|o| o.name()).collect();
    c.is(
        "the operations",
        names
            == [
                "init",
                "issue-person",
                "issue-node",
                "revoke",
                "server-certs",
                "export-keys",
            ],
    );
    for byte in [0x00u8, 0x07, 0x10, 0x80, 0x81, 0xff] {
        c.is(
            &format!("{byte:#04x} is no operation"),
            Op::from_type(byte).is_none(),
        );
    }

    // ---- the documents on their own ----
    for (header, parse_fn, max_bytes, max_lines) in [
        (
            HEADER_H,
            (|t: &str| Hcall::parse(t.as_bytes()).map(|_| ())) as fn(&str) -> Result<(), Refusal>,
            hcall::SCHEMA.max_bytes,
            hcall::SCHEMA.max_lines,
        ),
        (
            HEADER_I,
            |t: &str| Icall::parse(t.as_bytes()).map(|_| ()),
            icall::SCHEMA.max_bytes,
            icall::SCHEMA.max_lines,
        ),
    ] {
        let name = header.lines().next().unwrap().to_owned();
        c.is(
            &format!("{name}: 2048 bytes and 16 lines"),
            (max_bytes, max_lines) == (2048, 16),
        );
        c.accept(&format!("{name}: only the header"), parse_fn(header));
        // 16 lines are read and refused for what they are. 17 lines are too many.
        c.refuse(
            &format!("{name}: 16 lines"),
            parse_fn(&format!("{header}{}", "x\n".repeat(14))),
            Refusal::BadFormat,
        );
        c.refuse(
            &format!("{name}: 17 lines"),
            parse_fn(&format!("{header}{}", "x\n".repeat(15))),
            Refusal::TooLarge,
        );
        c.refuse(
            &format!("{name}: 2049 bytes"),
            parse_fn(&format!("{header}{}", "x".repeat(2049 - header.len()))),
            Refusal::TooLarge,
        );
        c.refuse(
            &format!("{name}: version 2"),
            parse_fn(&header.replace("version = 1", "version = 2")),
            Refusal::BadVersion,
        );
        c.refuse(
            &format!("{name}: the other format"),
            parse_fn(&header.replace(
                header.lines().next().unwrap(),
                if header == HEADER_H {
                    "format = starwalk-icall"
                } else {
                    "format = starwalk-hcall"
                },
            )),
            Refusal::BadVersion,
        );
        c.refuse(
            &format!("{name}: a section"),
            parse_fn(&format!("{header}\n[x y]\n")),
            Refusal::BadFormat,
        );
    }
    // The order of the keys is part of the format.
    let swapped = build(HEADER_H, &H_ORDER, &[("epoch", "1"), ("rseq", "2")])
        .replace("epoch = 1\nrseq = 2\n", "rseq = 2\nepoch = 1\n");
    c.refuse(
        "keys of a helper call out of order",
        h_verdict(&swapped, Verb::Receipts, HDirection::Request),
        Refusal::BadFormat,
    );
    let swapped = build(HEADER_I, &I_ORDER, &[("org", "x"), ("address", "10.0.0.5")]).replace(
        "org = x\naddress = 10.0.0.5\n",
        "address = 10.0.0.5\norg = x\n",
    );
    c.refuse(
        "keys of an issuer call out of order",
        i_verdict(&swapped, Op::Init, IDirection::Request),
        Refusal::BadFormat,
    );
    c.refuse(
        "a key twice",
        h_verdict(
            &format!("{HEADER_H}rseq = 1\nrseq = 1\n"),
            Verb::Receipts,
            HDirection::Request,
        ),
        Refusal::BadFormat,
    );
    c.refuse(
        "a key that no call has",
        h_verdict(
            &format!("{HEADER_H}extra = 1\n"),
            Verb::Key,
            HDirection::Request,
        ),
        Refusal::BadFormat,
    );

    // The worked examples meet the rules of their verbs (C10 10).
    for (file, verb, direction) in [
        ("internal/hcall-decide", Verb::Decide, HDirection::Request),
        ("internal/hcall-logs", Verb::Logs, HDirection::Request),
        (
            "internal/hcall-position",
            Verb::Receipts,
            HDirection::Request,
        ),
        (
            "internal/hcall-position",
            Verb::Receipts,
            HDirection::Answer,
        ),
        ("internal/hcall-report", Verb::Report, HDirection::Request),
    ] {
        c.accept(file, h_verdict(&example(file), verb, direction));
    }
    for (file, op, direction) in [
        ("internal/icall-init", Op::Init, IDirection::Request),
        (
            "internal/icall-person",
            Op::IssuePerson,
            IDirection::Request,
        ),
        ("internal/icall-node", Op::IssueNode, IDirection::Request),
        ("internal/icall-revoke", Op::Revoke, IDirection::Request),
        (
            "internal/icall-revoke-node",
            Op::Revoke,
            IDirection::Request,
        ),
        ("internal/icall-export", Op::ExportKeys, IDirection::Request),
        ("internal/icall-issued", Op::IssuePerson, IDirection::Answer),
    ] {
        c.accept(file, i_verdict(&example(file), op, direction));
    }
    // The passphrase of an answer is a secret: it reads, and it does not show in `Debug`.
    let issued = Icall::parse(&example_bytes("internal/icall-issued")).unwrap();
    c.is(
        "the passphrase is readable",
        issued.passphrase.as_ref().and_then(|p| p.expose_str())
            == Some("lantern-copper-meadow-quartz-harbor"),
    );
    c.is(
        "the passphrase is not in Debug",
        !format!("{issued:?}").contains("lantern"),
    );
    // The same document sent as a request of another verb is refused.
    c.refuse(
        "a position as a `report`",
        h_verdict(
            &example("internal/hcall-position"),
            Verb::Report,
            HDirection::Request,
        ),
        Refusal::BadFormat,
    );
    c.refuse(
        "a decide as a `find`",
        h_verdict(
            &example("internal/hcall-decide"),
            Verb::Find,
            HDirection::Request,
        ),
        Refusal::BadFormat,
    );
    c.refuse(
        "the issued answer as a request",
        i_verdict(
            &example("internal/icall-issued"),
            Op::IssuePerson,
            IDirection::Request,
        ),
        Refusal::BadFormat,
    );
    c.refuse(
        "version 2 of a call",
        h_verdict(
            &change(
                &example("internal/hcall-report"),
                "version = 1",
                "version = 2",
            ),
            Verb::Report,
            HDirection::Request,
        ),
        Refusal::BadVersion,
    );

    // The fuzz entries hold on these documents.
    for file in [
        "internal/hcall-decide",
        "internal/hcall-logs",
        "internal/hcall-position",
        "internal/hcall-report",
        "internal/icall-init",
        "internal/icall-issued",
        "internal/icall-revoke",
    ] {
        let bytes = example_bytes(file);
        c.is(
            &format!("{file}: fuzz entries"),
            hcall_parse(&bytes).is_ok() && icall_parse(&bytes).is_ok(),
        );
    }
    c.done();
}
