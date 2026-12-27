//! A stand-in Horizon on a lab node, with the helper and the agent running under systemd. It
//! enrols the node with test keys and a test CA, sends it work as Horizon will, and prints what
//! comes back. For machines that hold nothing of value: the keys are test values.
//!
//! Run as root, after `node-install.sh`: `standin [folder]`. With a folder it writes there what a
//! person can check elsewhere with `sw-check chain`: the receipts it got, as a journal, and the
//! node's report key.
//!
//! `standin apps` enrols a server again that had 0.1.0 and apps before, and says what it reports of them.
//! `standin click <verb> <app>` does the same, presses one button, and says what came back.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use starwalk_node_priv::client;
use sw_docs::policy::{Environment, Policy as OldPolicy, Signer, Star};
use sw_docs::v2::Action;
use sw_docs::v2::approval::{Approval, Ask, Change, OfApp};
use sw_docs::v2::click::{Click, Target};
use sw_docs::v2::hcall::{Hcall, Verb};
use sw_docs::v2::policy::{Click as Allowed, Policy};
use sw_docs::v2::receipt::Receipt;
use sw_docs::v2::report::Report;
use sw_docs::v2::wire::{Lines, Parts, Read, ReadKind, Work, WorkAck};
use sw_docs::wire::{Bye, Stored, Welcome, WorkKind};
use sw_docs::{Enrol, OwnerFile};
use sw_frame::Kind;
use sw_journal::journal;
use sw_sig::{Namespace, sha256};
use sw_testkit::TestKey;
use sw_testkit::horizon::{Ca, Horizon, Listen, Session};
use sw_text::PublicKey;

const NODE: &str = "app-1";
const ROOT: &str = "/run/starwalk-node/root.sock";
const PORT: u16 = 9443;
const SOON: Duration = Duration::from_secs(30);
/// How long a receipt may take: a restart waits until the app has run for a while.
const ACTION: Duration = Duration::from_secs(150);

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

/// Rules with two signers, an owner and the daily clicks.
fn policy(version: u32) -> Result<Policy, String> {
    let signer = |person: &str, seed: u8| -> Result<Signer, String> {
        Ok(Signer {
            person: person.to_owned(),
            keys: vec![key(seed)?.hardware().map_err(fault)?],
            apps: Star::All,
            actions: Star::Only(vec!["deploy".to_owned(), "remove".to_owned()]),
        })
    };
    let old = OldPolicy {
        policy_version: version,
        applies_to: Star::Only(vec![NODE.to_owned()]),
        max_validity: 3600,
        registries: vec!["docker.io".to_owned()],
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
    };
    let mut policy = Policy::read(&old.to_bytes().map_err(text)?).map_err(text)?;
    for environment in &mut policy.environments {
        environment.clicks = vec![Allowed::Restart, Allowed::Start, Allowed::Stop];
    }
    Ok(policy)
}

/// An approval for an app that is not there, so that nothing runs: adding one is not built yet.
fn approval() -> Result<Vec<u8>, String> {
    let created = now();
    let of = OfApp {
        name: "web".to_owned(),
        environment: "production".to_owned(),
        generation: 1,
        base: None,
    };
    let approval = Approval {
        id: "7k2f9qxm4a8b6c3d5e1g0h2001".to_owned(),
        node: NODE.to_owned(),
        created,
        expires: created + 3600,
        proposer: "admin-lead".to_owned(),
        reason: None,
        ask: Ask::App(of, Change::Stop),
    };
    approval.to_bytes().map_err(text)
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

/// Sends an item with its signatures, and gives what the node answered and decided.
fn send(
    session: &mut Session,
    kind: WorkKind,
    item: &[u8],
    seeds: &[u8],
    what: &str,
    kept: &mut Vec<u8>,
) -> Result<(), String> {
    let status = deliver(session, kind, item, seeds)?;
    if status == "duplicate" {
        say(&format!("{what}: {status}"));
        return Ok(());
    }
    let receipt = stored(session, kept)?;
    say(&format!(
        "{what}: {status}, then receipt {} {} ({})",
        receipt.rseq, receipt.result, receipt.code
    ));
    Ok(())
}

/// Sends an item with its signatures, and gives what the node answered.
fn deliver(
    session: &mut Session,
    kind: WorkKind,
    item: &[u8],
    seeds: &[u8],
) -> Result<String, String> {
    let namespace = match kind {
        WorkKind::Intent => Namespace::Intent,
        WorkKind::Bundle => Namespace::Policy,
    };
    let header = Work {
        kind,
        id: "7k2f9qxm4a8b6c3d5e1g0h2j4n".to_owned(),
        digest: sha256(item).map_err(text)?,
        parts: Parts {
            files: None,
            list: None,
            signatures: u32::try_from(seeds.len()).map_err(text)?,
        },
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
    Ok(ack.status.as_str().to_owned())
}

/// Takes the next receipt, keeps it, and tells the node that it is stored.
fn stored(session: &mut Session, kept: &mut Vec<u8>) -> Result<Receipt, String> {
    let frame = session.expect(Kind::Receipt, ACTION).map_err(fault)?;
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

fn run(folder: Option<&str>) -> Result<(), String> {
    let ca = Ca::new().map_err(fault)?;
    let listen = Listen {
        port: PORT,
        frames: sw_frame::v2::from_node(),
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
        protocol: 2,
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
    let approval = approval()?;
    for (seeds, what) in [
        ([98, 99], "approval signed by strangers"),
        ([1, 2], "approval signed by both admins"),
        ([1, 2], "the same again"),
    ] {
        send(
            &mut session,
            WorkKind::Intent,
            &approval,
            &seeds,
            what,
            &mut kept,
        )?;
    }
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
    if let Some(folder) = folder {
        let folder = Path::new(folder);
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

/// Enrols the node and takes its session to the point where it takes work: welcomed, with its
/// first receipt stored and its first report read.
fn connect(again: bool) -> Result<(Horizon, Session), String> {
    let ca = Ca::new().map_err(fault)?;
    let listen = Listen {
        port: PORT,
        frames: sw_frame::v2::from_node(),
        ..Listen::default()
    };
    let horizon = Horizon::new(&ca, &listen).map_err(fault)?;
    enrol(&ca, again)?;
    // An agent enrolled before may still try with its old certificate: the next one is ours.
    let until = std::time::Instant::now() + SOON;
    let mut session = loop {
        match horizon.accept(SOON) {
            Ok(session) => break session,
            Err(_) if std::time::Instant::now() < until => {}
            Err(error) => return Err(fault(error)),
        }
    };
    session.expect(Kind::Hello, SOON).map_err(fault)?;
    let welcome = Welcome {
        protocol: 2,
        time: now(),
        ping: 120,
        idle: 600,
    };
    session
        .send(Kind::Welcome, vec![welcome.to_bytes().map_err(text)?])
        .map_err(fault)?;
    let first = stored(&mut session, &mut Vec::new())?;
    say(&format!(
        "connected: receipt {}: {}",
        first.rseq, first.code
    ));
    Ok((horizon, session))
}

/// Reads a report and says what it holds of its apps.
fn apps_of(session: &mut Session) -> Result<(), String> {
    let read = Read {
        id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
        kind: ReadKind::Report,
        app: None,
        container: None,
        docker: Vec::new(),
        image: None,
        lines: Lines::default(),
    };
    // The monitor looks every 10 seconds.
    std::thread::sleep(Duration::from_secs(11));
    let asked = now();
    session
        .send(Kind::Read, vec![read.to_bytes().map_err(text)?])
        .map_err(fault)?;
    // Reports sent before may still wait to be read: the answer is one made after the question.
    let report = loop {
        let frame = session.expect(Kind::Report, SOON).map_err(fault)?;
        let report = Report::parse(frame.parts.first().ok_or("no report")?).map_err(text)?;
        if report.time >= asked {
            break report;
        }
    };
    if report.apps.is_empty() {
        say("report: no app runs");
    }
    for app in &report.apps {
        let ports: Vec<_> = app.ports.iter().map(|port| format!("{port:?}")).collect();
        say(&format!(
            "report: app {} generation {} {} since {}, {}",
            app.name,
            app.generation,
            app.state.as_str(),
            app.since,
            ports.join(", "),
        ));
    }
    Ok(())
}

/// Presses a button for an app, and says what came back.
fn press(session: &mut Session, verb: Action, app: &str) -> Result<(), String> {
    let click = Click {
        // Another one for each second.
        id: format!("6k2f9qxm4a8b{:014}", now()),
        node: NODE.to_owned(),
        created: now(),
        verb,
        target: Target::App(app.to_owned()),
        by: "admin-lead".to_owned(),
    };
    session
        .send(Kind::Click, vec![click.to_bytes().map_err(text)?])
        .map_err(fault)?;
    let ack = session.expect(Kind::WorkAck, SOON).map_err(fault)?;
    let ack = WorkAck::parse(ack.parts.first().ok_or("no ack")?).map_err(text)?;
    let what = format!("{} {app}: {}", verb.as_str(), ack.status.as_str());
    if let Some(code) = ack.code {
        say(&format!("{what} ({code})"));
        return Ok(());
    }
    let receipt = stored(session, &mut Vec::new())?;
    say(&format!(
        "{what}, then receipt {} {} ({})",
        receipt.rseq, receipt.result, receipt.code
    ));
    Ok(())
}

fn main() -> Result<(), String> {
    let given: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = given.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] => run(None),
        ["apps"] => {
            let (_horizon, mut session) = connect(true)?;
            apps_of(&mut session)
        }
        ["click", verb, app] => {
            let known = Action::ALL.iter().find(|action| action.as_str() == *verb);
            let verb = *known.ok_or("no such verb")?;
            let (_horizon, mut session) = connect(true)?;
            press(&mut session, verb, app)?;
            apps_of(&mut session)
        }
        [folder] => run(Some(folder)),
        _ => Err("usage: standin [folder] | apps | click <verb> <app>".to_owned()),
    }
}
