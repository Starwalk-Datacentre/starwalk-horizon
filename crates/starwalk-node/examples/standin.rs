//! A stand-in Horizon on a lab node, with the helper and the agent running under systemd. It
//! enrols the node with test keys and a test CA, sends it work as Horizon will, and prints what
//! comes back. For machines that hold nothing of value: the keys are test values.
//!
//! Run as root, after `node-install.sh`: `standin [folder]`. With a folder it writes there what a
//! person can check elsewhere with `sw-check chain`: the receipts it got, as a journal, and the
//! node's report key.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use starwalk_node_priv::client;
use sw_docs::hcall::{Hcall, Verb};
use sw_docs::policy::{Environment, Policy, Signer, Star};
use sw_docs::wire::{Bye, Read, Stored, Welcome, Work, WorkAck, WorkKind};
use sw_docs::{Action, Deploy, Enrol, Intent, Logs, OwnerFile, Receipt, Report};
use sw_frame::Kind;
use sw_journal::journal;
use sw_sig::{Namespace, sha256};
use sw_testkit::TestKey;
use sw_testkit::horizon::{Ca, Horizon, Listen, Session};
use sw_text::{Health, Image, PublicKey};

const NODE: &str = "app-1";
const ROOT: &str = "/run/starwalk-node/root.sock";
const PORT: u16 = 9443;
const SOON: Duration = Duration::from_secs(30);

fn say(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn text<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

fn fault(e: sw_testkit::Fault) -> String {
    e.0.to_owned()
}

fn key(seed: u8) -> Result<TestKey, String> {
    TestKey::new(seed).map_err(fault)
}

fn policy(version: u32) -> Result<Policy, String> {
    let signer = |person: &str, seed: u8| -> Result<Signer, String> {
        Ok(Signer {
            person: person.to_owned(),
            keys: vec![key(seed)?.hardware().map_err(fault)?],
            apps: Star::All,
            actions: Star::Only(vec!["deploy".to_owned(), "remove".to_owned()]),
        })
    };
    Ok(Policy {
        policy_version: version,
        applies_to: Star::Only(vec![NODE.to_owned()]),
        max_validity: 3600,
        registries: vec!["registry.example.com".to_owned()],
        memory_mb_per_app: 512,
        cpu_millis_per_app: None,
        apps_max: 20,
        app_ports_first: None,
        app_ports_last: None,
        power_config: false,
        power_self_update: false,
        power_software_keys: false,
        environments: vec![Environment {
            name: "production".to_owned(),
            signers: 2,
            verify_required: None,
        }],
        apps: Vec::new(),
        signers: vec![signer("admin-dev", 2)?, signer("admin-lead", 1)?],
    })
}

/// Enrols the node as `sw node add` will, with a certificate of the stand-in's CA. `again` enrols
/// an enrolled node, as `--replace` does. Gives the node's report key, which is what `sw` pins.
fn enrol(ca: &Ca, again: bool) -> Result<PublicKey, String> {
    let ask = |verb, call: &Hcall, parts| client::call(Path::new(ROOT), verb, call, parts);
    let call = Hcall {
        node: Some(NODE.to_owned()),
        replace: again.then_some(true),
        ..Hcall::default()
    };
    let begun = ask(Verb::EnrolBegin, &call, Vec::new())?;
    let proof = Enrol::parse(begun.get(1).ok_or("no proof")?).map_err(text)?;
    let certificate = ca
        .node_certificate(NODE, &proof.public_key)
        .map_err(fault)?;
    let conf = format!(
        "format = starwalk-nodeconf\nversion = 1\nnode = {NODE}\nhorizon = 127.0.0.1\n\
         agent_port = {PORT}\n"
    );
    let owner = OwnerFile {
        required: 1,
        keys: vec![key(10)?.hardware().map_err(fault)?],
    };
    let parts = vec![
        conf.into_bytes(),
        certificate.into_bytes(),
        ca.pem().as_bytes().to_vec(),
        owner.to_bytes().map_err(text)?,
        policy(1)?.to_bytes().map_err(text)?,
    ];
    let call = Hcall {
        owner: Some(true),
        ..Hcall::default()
    };
    ask(Verb::EnrolFinish, &call, parts)?;
    say("enrolled: the helper has its files, and systemd (re)started the agent");
    Ok(proof.report_key)
}

fn intent(number: u32, generation: u32) -> Result<Vec<u8>, String> {
    Intent {
        id: format!("7k2f9qxm4a8b6c3d5e1g0h2{number:03}"),
        node: NODE.to_owned(),
        app: "shop".to_owned(),
        environment: "production".to_owned(),
        generation,
        created: now() - 5,
        expires: now() + 600,
        proposer: "admin-dev".to_owned(),
        action: Action::Deploy(Deploy {
            image: Image {
                registry: "registry.example.com".to_owned(),
                path: "shop".to_owned(),
                digest: [7; 32],
            },
            port: 8080,
            health: Health::Tcp,
            health_wait: None,
            memory_mb: None,
            cpu_millis: None,
        }),
        reason: "A lab test".to_owned(),
    }
    .to_bytes()
    .map_err(text)
}

/// Sends an item with its signatures, and gives what the node answered and decided.
fn send(
    session: &mut Session,
    kind: WorkKind,
    item: &[u8],
    seeds: &[u8],
    what: &str,
    kept: &mut Vec<u8>,
) -> Result<(), String> {
    let namespace = match kind {
        WorkKind::Intent => Namespace::Intent,
        WorkKind::Bundle => Namespace::Policy,
    };
    let header = Work {
        kind,
        id: "7k2f9qxm4a8b6c3d5e1g0h2j4n".to_owned(),
        digest: sha256(item).map_err(text)?,
        signatures: u32::try_from(seeds.len()).map_err(text)?,
    };
    let mut parts = vec![header.to_bytes().map_err(text)?, item.to_vec()];
    for &seed in seeds {
        parts.push(
            key(seed)?
                .sign_hardware(namespace, item, 0x01, 1)
                .map_err(fault)?,
        );
    }
    session.send(Kind::Work, parts).map_err(fault)?;
    let ack = session.expect(Kind::WorkAck, SOON).map_err(fault)?;
    let ack = WorkAck::parse(ack.parts.first().ok_or("no ack")?).map_err(text)?;
    if ack.status.as_str() == "duplicate" {
        say(&format!("{what}: {}", ack.status.as_str()));
        return Ok(());
    }
    let receipt = stored(session, kept)?;
    say(&format!(
        "{what}: {}, then receipt {} {} ({})",
        ack.status.as_str(),
        receipt.rseq,
        receipt.result,
        receipt.code
    ));
    Ok(())
}

/// Takes the next receipt, keeps it, and tells the node that it is stored.
fn stored(session: &mut Session, kept: &mut Vec<u8>) -> Result<Receipt, String> {
    let frame = session.expect(Kind::Receipt, SOON).map_err(fault)?;
    let bytes = frame.parts.first().ok_or("no receipt")?;
    let receipt = Receipt::parse(bytes).map_err(text)?;
    let signature = frame.parts.get(1).ok_or("no signature")?;
    kept.extend(journal::record(bytes, signature).map_err(text)?);
    let stored = Stored {
        epoch: receipt.epoch,
        rseq: receipt.rseq,
    };
    session
        .send(Kind::Stored, vec![stored.to_bytes().map_err(text)?])
        .map_err(fault)?;
    Ok(receipt)
}

fn run() -> Result<(), String> {
    let ca = Ca::new().map_err(fault)?;
    let listen = Listen {
        port: PORT,
        ..Listen::default()
    };
    let horizon = Horizon::new(&ca, &listen).map_err(fault)?;
    let report_key = enrol(&ca, false)?;
    let mut kept = Vec::new();
    let mut session = horizon.accept(SOON).map_err(fault)?;
    let hello = session.expect(Kind::Hello, SOON).map_err(fault)?;
    say(&format!(
        "the agent connected and said HELLO: {} bytes",
        hello.parts.first().map_or(0, Vec::len)
    ));
    let welcome = Welcome {
        protocol: 1,
        time: now(),
        ping: 30,
        idle: 90,
    };
    session
        .send(Kind::Welcome, vec![welcome.to_bytes().map_err(text)?])
        .map_err(fault)?;
    let first = stored(&mut session, &mut kept)?;
    say(&format!(
        "receipt {}: {} ({}), kept until STORED",
        first.rseq, first.result, first.code
    ));
    let report = session.expect(Kind::Report, SOON).map_err(fault)?;
    let report = Report::parse(report.parts.first().ok_or("no report")?).map_err(text)?;
    say(&format!(
        "report: {} on {}, {}, state {}, cpu {} mem {} disk {}",
        report.node,
        report.os,
        report.runtime,
        report.state,
        report.cpu_percent,
        report.memory_percent,
        report.disk_percent
    ));
    let item = intent(1, 1)?;
    send(
        &mut session,
        WorkKind::Intent,
        &item,
        &[1],
        "deploy, one signature",
        &mut kept,
    )?;
    let next = intent(2, 2)?;
    send(
        &mut session,
        WorkKind::Intent,
        &next,
        &[1, 2],
        "deploy, two signatures",
        &mut kept,
    )?;
    send(
        &mut session,
        WorkKind::Intent,
        &next,
        &[1, 2],
        "the same again",
        &mut kept,
    )?;
    send(
        &mut session,
        WorkKind::Intent,
        &intent(3, 2)?,
        &[1, 2],
        "generation 2 again",
        &mut kept,
    )?;
    send(
        &mut session,
        WorkKind::Intent,
        &intent(4, 3)?,
        &[99, 98],
        "signed by strangers",
        &mut kept,
    )?;
    let bundle = policy(2)?.to_bytes().map_err(text)?;
    send(
        &mut session,
        WorkKind::Bundle,
        &bundle,
        &[10],
        "policy bundle 2 from the owner",
        &mut kept,
    )?;
    let older = policy(1)?.to_bytes().map_err(text)?;
    send(
        &mut session,
        WorkKind::Bundle,
        &older,
        &[10],
        "policy bundle 1 again",
        &mut kept,
    )?;
    let read = Read {
        id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
        logs: true,
        app: Some("shop".to_owned()),
        lines: Some(10),
        since: None,
    };
    session
        .send(Kind::Read, vec![read.to_bytes().map_err(text)?])
        .map_err(fault)?;
    let logs = session.expect(Kind::Logs, SOON).map_err(fault)?;
    let header = Logs::parse(logs.parts.first().ok_or("no logs")?).map_err(text)?;
    say(&format!(
        "logs of shop: {} lines, {} bytes",
        header.lines, header.bytes
    ));
    if let Some(folder) = std::env::args().nth(1) {
        let folder = Path::new(&folder);
        std::fs::write(folder.join("receipts.bin"), &kept).map_err(text)?;
        std::fs::write(folder.join("report-key.pub"), format!("{report_key}\n")).map_err(text)?;
        say("wrote the receipts and the node's report key");
    }
    // Enrolled again while it runs: the agent is restarted, says BYE, and comes back with the
    // new certificate.
    let old = session.certificate.clone();
    let _ = enrol(&ca, true)?;
    let last = session.closed(SOON).map_err(fault)?;
    let bye = last
        .iter()
        .rev()
        .find(|f| f.ftype == Kind::Bye.byte())
        .and_then(|f| Bye::parse(f.parts.first()?).ok())
        .map_or_else(|| "no BYE".to_owned(), |b| format!("BYE {}", b.code));
    say(&format!("the old session ended with {bye}"));
    let mut session = horizon.accept(SOON).map_err(fault)?;
    session.expect(Kind::Hello, SOON).map_err(fault)?;
    say(&format!(
        "connected again, with {} certificate",
        if session.certificate == old {
            "the same"
        } else {
            "a new"
        }
    ));
    Ok(())
}

fn main() -> Result<(), String> {
    run()
}
