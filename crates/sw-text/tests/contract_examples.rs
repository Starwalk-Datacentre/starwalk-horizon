#![cfg(test)]
//! The worked examples of the contracts (docs/contracts/examples) are read as data. Each one must
//! parse under a schema that is written here from the contract's field table, and writing it back
//! must give the same bytes. This shows that a format as data (C1 3.3) is enough for the
//! documents of C2, C3 and C4, and for two shapes of the later contracts.
//!
//! The real schemas are `sw-docs`' work. These are only enough to read the examples.

use std::fs;
use std::path::PathBuf;

use sw_text::{Field, Fields, Refusal, Scalar, Schema, SectionKind, Type, Value, parse, write};

fn example(path: &str) -> Vec<u8> {
    let mut file = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    file.push("../../docs/contracts/examples");
    file.push(path);
    fs::read(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()))
}

const INTENT: [Field<'static>; 16] = [
    Field::required("id", Type::ID),
    Field::required("node", Type::NAME),
    Field::required("app", Type::NAME),
    Field::required("environment", Type::NAME),
    Field::required("generation", Type::UINT),
    Field::required("created", Type::TIME),
    Field::required("expires", Type::TIME),
    Field::required("proposer", Type::NAME),
    Field::required("action", Type::NAME),
    Field::required("reason", Type::TEXT),
    // The keys of `deploy`. A `remove` has none of them, so they are optional to the format.
    Field::optional("image", Type::IMAGE),
    Field::optional("port", Type::PORT),
    Field::optional("health", Type::HEALTH),
    Field::optional("health_wait", Type::UINT),
    Field::optional("memory_mb", Type::UINT),
    Field::optional("cpu_millis", Type::UINT),
];

const POLICY: [Field<'static>; 12] = [
    Field::required("policy_version", Type::UINT),
    Field::required("applies_to", Type::Star(Scalar::Name)),
    Field::required("max_validity", Type::UINT),
    Field::required("registries", Type::List(Scalar::Registry)),
    Field::required("memory_mb_per_app", Type::UINT),
    Field::optional("cpu_millis_per_app", Type::UINT),
    Field::required("apps_max", Type::UINT),
    Field::optional("app_ports_first", Type::PORT),
    Field::optional("app_ports_last", Type::PORT),
    Field::required("power_config", Type::BOOL),
    Field::required("power_self_update", Type::BOOL),
    Field::required("power_software_keys", Type::BOOL),
];
const ENVIRONMENT: [Field<'static>; 2] = [
    Field::required("signers", Type::UINT),
    Field::optional("verify_required", Type::BOOL),
];
const APP: [Field<'static>; 1] = [Field::required("environment", Type::NAME)];
const SIGNER: [Field<'static>; 6] = [
    Field::required("key_1", Type::PUBKEY),
    Field::optional("key_2", Type::PUBKEY),
    Field::optional("key_3", Type::PUBKEY),
    Field::optional("key_4", Type::PUBKEY),
    Field::required("apps", Type::Star(Scalar::Name)),
    Field::required("actions", Type::Star(Scalar::Name)),
];
const POLICY_SECTIONS: [SectionKind<'static>; 3] = [
    SectionKind::new("environment", 16, &ENVIRONMENT),
    SectionKind::new("app", 256, &APP),
    SectionKind::new("signer", 64, &SIGNER),
];

const OWNER: [Field<'static>; 4] = [
    Field::required("required", Type::UINT),
    Field::required("key_1", Type::PUBKEY),
    Field::optional("key_2", Type::PUBKEY),
    Field::optional("key_3", Type::PUBKEY),
];

const RECEIPT: [Field<'static>; 13] = [
    Field::required("node", Type::NAME),
    Field::required("epoch", Type::UINT),
    Field::required("rseq", Type::UINT),
    Field::required("prev", Type::DIGEST),
    Field::required("time", Type::TIME),
    Field::required("kind", Type::CODE),
    Field::required("digest", Type::DIGEST),
    Field::optional("ref", Type::ID),
    Field::required("result", Type::CODE),
    Field::required("code", Type::CODE),
    Field::required("policy_version", Type::UINT),
    Field::optional("app", Type::NAME),
    Field::optional("generation", Type::UINT),
];
const SIGNATURE: [Field<'static>; 5] = [
    Field::required("key", Type::KEYFP),
    Field::optional("person", Type::NAME),
    Field::optional("flags", Type::UINT),
    Field::optional("counter", Type::UINT),
    Field::required("result", Type::CODE),
];
const RECEIPT_SECTIONS: [SectionKind<'static>; 1] = [SectionKind::new("signature", 8, &SIGNATURE)];

const DENYLIST: [Field<'static>; 1] = [Field::required("updated", Type::TIME)];
const SERIAL: [Field<'static>; 4] = [
    Field::required("kind", Type::CODE),
    Field::required("who", Type::NAME),
    Field::required("time", Type::TIME),
    Field::required("reason", Type::CODE),
];
const DENYLIST_SECTIONS: [SectionKind<'static>; 1] = [SectionKind::new("serial", 300, &SERIAL)];

#[test]
fn contract_examples() {
    // C2: the intent, 428 bytes, request digest 4ab5aa23...
    let intent = Schema::new("starwalk-intent", 1, &INTENT, &[]).with_max_bytes(4096);
    let bytes = example("intent");
    assert_eq!(bytes.len(), 428);
    let doc = parse(&bytes, &intent);
    assert!(doc.is_ok(), "intent: {doc:?}");
    let doc = doc.unwrap_or_default();
    assert_eq!(write(&doc, &intent).as_deref(), Ok(bytes.as_slice()));
    assert_eq!(doc.string("id"), Some("7k2f9qxm4a8b6c3d5e1g0h2j4n"));
    assert_eq!(doc.string("node"), Some("app-1"));
    assert_eq!(doc.uint("generation"), Some(42));
    assert_eq!(doc.time("created"), Some(1_797_603_410));
    assert_eq!(
        doc.string("reason"),
        Some("Release 2026.12.3: checkout fix")
    );
    assert_eq!(
        doc.get("image")
            .and_then(Value::as_image)
            .map(|i| i.registry.as_str()),
        Some("registry.example.com")
    );
    assert_eq!(doc.get("port").and_then(Value::as_port), Some(8080));
    assert_eq!(doc.uint("health_wait"), Some(30));
    assert_eq!(doc.uint("memory_mb"), Some(256));
    assert_eq!(doc.get("cpu_millis"), None);

    // C3: the policy, 940 bytes, three signers, two environments, one pinned app.
    let policy = Schema::new("starwalk-policy", 1, &POLICY, &POLICY_SECTIONS).with_max_bytes(65536);
    let bytes = example("policy");
    assert_eq!(bytes.len(), 940);
    let doc = parse(&bytes, &policy);
    assert!(doc.is_ok(), "policy: {doc:?}");
    let doc = doc.unwrap_or_default();
    assert_eq!(write(&doc, &policy).as_deref(), Ok(bytes.as_slice()));
    assert_eq!(doc.uint("policy_version"), Some(7));
    assert_eq!(
        doc.get("applies_to")
            .and_then(Value::as_list)
            .map(<[Value]>::len),
        Some(1)
    );
    assert_eq!(doc.sections("environment").count(), 2);
    assert_eq!(doc.sections("app").count(), 1);
    let signers: Vec<&str> = doc.sections("signer").map(|s| s.name()).collect();
    assert_eq!(signers, ["admin-dev", "admin-lead", "admin-ops"]);
    let lead = doc.section("signer", "admin-lead");
    assert_eq!(
        lead.and_then(|s| s.get("apps")).map(Value::is_all),
        Some(true)
    );
    assert_eq!(
        doc.section("signer", "admin-dev")
            .and_then(|s| s.get("apps"))
            .and_then(Value::as_list)
            .map(<[Value]>::len),
        Some(1)
    );
    assert_eq!(
        doc.section("environment", "production")
            .and_then(|s| s.uint("signers")),
        Some(2)
    );

    // C4: the owner file, 185 bytes.
    let owner = Schema::new("starwalk-owner", 1, &OWNER, &[]).with_max_bytes(2048);
    let bytes = example("owner");
    assert_eq!(bytes.len(), 185);
    let doc = parse(&bytes, &owner);
    assert!(doc.is_ok(), "owner: {doc:?}");
    let doc = doc.unwrap_or_default();
    assert_eq!(write(&doc, &owner).as_deref(), Ok(bytes.as_slice()));
    assert_eq!(doc.uint("required"), Some(1));
    assert_eq!(
        doc.get("key_1")
            .and_then(Value::as_pubkey)
            .and_then(|k| k.application()),
        Some("ssh:")
    );

    // C6 shape: a receipt with sections named by a number, optional keys in between.
    let receipt =
        Schema::new("starwalk-receipt", 1, &RECEIPT, &RECEIPT_SECTIONS).with_max_bytes(16384);
    for file in ["wire/receipt1", "wire/receipt2"] {
        let bytes = example(file);
        let doc = parse(&bytes, &receipt);
        assert!(doc.is_ok(), "{file}: {doc:?}");
        assert_eq!(
            write(&doc.unwrap_or_default(), &receipt).as_deref(),
            Ok(bytes.as_slice()),
            "{file}"
        );
    }
    let two = parse(&example("wire/receipt2"), &receipt).unwrap_or_default();
    assert_eq!(two.sections("signature").count(), 2);
    assert_eq!(
        two.section("signature", "2")
            .and_then(|s| s.uint("counter")),
        Some(12)
    );
    assert_eq!(
        two.get("prev").and_then(Value::as_digest).map(|d| d.len()),
        Some(32)
    );

    // C7 shape: a list of sections whose names are 32 hex characters.
    let denylist = Schema::new("starwalk-denylist", 1, &DENYLIST, &DENYLIST_SECTIONS);
    let bytes = example("install/denylist");
    let doc = parse(&bytes, &denylist);
    assert!(doc.is_ok(), "denylist: {doc:?}");
    assert_eq!(
        write(&doc.unwrap_or_default(), &denylist).as_deref(),
        Ok(bytes.as_slice())
    );

    // The same examples with one defect each: nothing is repaired, and the refusal is a code.
    let intent_bytes = example("intent");
    let text = String::from_utf8_lossy(&intent_bytes).into_owned();
    let defects: Vec<(&str, String, Refusal)> = vec![
        (
            "trailing space",
            text.replacen("node = app-1\n", "node = app-1 \n", 1),
            Refusal::BadFormat,
        ),
        ("CRLF", text.replace('\n', "\r\n"), Refusal::BadFormat),
        (
            "no final LF",
            text.trim_end_matches('\n').to_owned(),
            Refusal::BadFormat,
        ),
        (
            "tab",
            text.replacen("app = shop", "app\t= shop", 1),
            Refusal::BadFormat,
        ),
        (
            "two spaces",
            text.replacen("app = shop", "app  = shop", 1),
            Refusal::BadFormat,
        ),
        (
            "empty value",
            text.replacen("app = shop", "app = ", 1),
            Refusal::BadFormat,
        ),
        (
            "keys swapped",
            text.replacen(
                "node = app-1\napp = shop\n",
                "app = shop\nnode = app-1\n",
                1,
            ),
            Refusal::BadFormat,
        ),
        (
            "key twice",
            text.replacen("app = shop\n", "app = shop\napp = shop\n", 1),
            Refusal::BadFormat,
        ),
        (
            "unknown key",
            text.replacen("port = 8080\n", "port = 8080\nextra = 1\n", 1),
            Refusal::BadFormat,
        ),
        (
            "leading zero",
            text.replacen("generation = 42", "generation = 042", 1),
            Refusal::BadFormat,
        ),
        (
            "upper case name",
            text.replacen("app = shop", "app = Shop", 1),
            Refusal::BadFormat,
        ),
        (
            "tag, no digest",
            text.replacen("@sha256:", ":", 1),
            Refusal::BadFormat,
        ),
        (
            "non ASCII",
            text.replacen("checkout fix", "checkout f\u{ef}x", 1),
            Refusal::BadFormat,
        ),
        (
            "empty line",
            text.replacen("port = 8080\n", "port = 8080\n\n", 1),
            Refusal::BadFormat,
        ),
        (
            "leading empty line",
            format!("\n{text}"),
            Refusal::BadFormat,
        ),
        (
            "version 2",
            text.replacen("version = 1", "version = 2", 1),
            Refusal::BadVersion,
        ),
        (
            "other format",
            text.replacen("starwalk-intent", "starwalk-policy", 1),
            Refusal::BadVersion,
        ),
    ];
    for (what, changed, want) in defects {
        assert_eq!(
            parse(changed.as_bytes(), &intent).map(|_| ()),
            Err(want),
            "{what}"
        );
    }
}

/// Every document under `docs/contracts/examples` that starts with a `format` line.
fn example_documents(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.map(|e| e.path()).unwrap_or_default())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            example_documents(&path, out);
        } else if fs::read(&path).is_ok_and(|b| b.starts_with(b"format = ")) {
            out.push(path);
        }
    }
}

#[test]
fn every_value_in_every_example_has_a_type() {
    let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    root.push("../../docs/contracts/examples");
    let mut files = Vec::new();
    example_documents(&root, &mut files);
    assert!(files.len() >= 20, "{} documents found", files.len());

    // Without the type that holds any text: with it this test would say nothing.
    let mut types = Vec::new();
    for scalar in Scalar::ALL.into_iter().filter(|s| *s != Scalar::String) {
        types.extend([Type::Scalar(scalar), Type::List(scalar), Type::Star(scalar)]);
    }
    let mut problems = Vec::new();
    let mut values = 0;
    for file in &files {
        let text = fs::read_to_string(file).unwrap_or_default();
        for line in text.lines().filter(|l| !l.is_empty()) {
            values += 1;
            let ok = if let Some(inner) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                inner.split_once(' ').is_some_and(|(kind, name)| {
                    Type::CODE.check(kind).is_ok() && Type::NAME.check(name).is_ok()
                })
            } else if let Some((_, value)) = line.split_once(" = ") {
                types.iter().any(|ty| ty.check(value).is_ok())
            } else {
                false
            };
            if !ok {
                let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("?");
                problems.push(format!("{name}: {line}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "{} of {values} lines:\n{}",
        problems.len(),
        problems.join("\n")
    );
}
