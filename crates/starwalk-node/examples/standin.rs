//! A stand-in Horizon on a lab node, with the helper and the agent running under systemd. It
//! enrols the node with test keys and a test CA, sends it work as Horizon will, and prints what
//! comes back. For machines that hold nothing of value: the keys are test values.
//!
//! Run as root, after `node-install.sh`: `standin [folder]`. With a folder it writes there what a
//! person can check elsewhere with `sw-check chain`: the receipts it got, as a journal, and the
//! node's report key.
//!
//! `standin apps` deploys `traefik/whoami` by digest from Docker Hub with rootless Podman, is
//! refused an image from another registry, forces a rollback before and after the switch, and
//! leaves the app running. `standin crash` kills the helper in the middle of a check, after a
//! second delivery. `standin remove` takes the app away again. Each takes a first generation, for
//! a node that knows the app already.

use std::io::Write;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use starwalk_node_priv::client;
use sw_docs::hcall::{Hcall, Verb};
use sw_docs::nodestate::app_user;
use sw_docs::policy::{Environment, Policy, Signer, Star};
use sw_docs::wire::{Bye, Read, Stored, Welcome, Work, WorkAck, WorkKind};
use sw_docs::{Action, Deploy, Enrol, Intent, Logs, OwnerFile, Receipt, Report};
use sw_frame::Kind;
use sw_journal::journal;
use sw_sig::{Namespace, sha256};
use sw_testkit::TestKey;
use sw_testkit::horizon::{Ca, Horizon, Listen, Session};
use sw_text::{Health, Image, PublicKey, Scalar, Value};

const NODE: &str = "app-1";
const ROOT: &str = "/run/starwalk-node/root.sock";
const PORT: u16 = 9443;
const SOON: Duration = Duration::from_secs(30);
/// How long a receipt may take: a deploy pulls an image and checks it twice.
const ACTION: Duration = Duration::from_secs(150);
/// The sample app by digest (`traefik/whoami` v1.10.2 and v1.10.3), and an image from a registry
/// that the policy does not list.
const WHOAMI_OLD: &str = "docker.io/traefik/whoami@sha256:\
1474027c316661cdec87df2623e13a41e7e1ce0ba99c24917631de8f300b5420";
const WHOAMI_NEW: &str = "docker.io/traefik/whoami@sha256:\
43a68d10b9dfcfc3ffbfe4dd42100dc9aeaf29b3a5636c856337a5940f1b4f1c";
const ELSEWHERE: &str = "quay.io/podman/hello@sha256:\
0000000000000000000000000000000000000000000000000000000000000000";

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

fn policy(version: u32, registry: &str) -> Result<Policy, String> {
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
        registries: vec![registry.to_owned()],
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
fn enrol(ca: &Ca, again: bool, registry: &str) -> Result<PublicKey, String> {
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
        policy(1, registry)?.to_bytes().map_err(text)?,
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
        ..Listen::default()
    };
    let horizon = Horizon::new(&ca, &listen).map_err(fault)?;
    let report_key = enrol(&ca, false, "registry.example.com")?;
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
    send(
        &mut session,
        WorkKind::Intent,
        &item,
        &[1, 2],
        "the same, now with two signatures",
        &mut kept,
    )?;
    send(
        &mut session,
        WorkKind::Intent,
        &item,
        &[1, 2],
        "the same again",
        &mut kept,
    )?;
    send(
        &mut session,
        WorkKind::Intent,
        &intent(2, 1)?,
        &[1, 2],
        "generation 1 again",
        &mut kept,
    )?;
    send(
        &mut session,
        WorkKind::Intent,
        &intent(3, 2)?,
        &[99, 98],
        "signed by strangers",
        &mut kept,
    )?;
    let bundle = policy(2, "registry.example.com")?
        .to_bytes()
        .map_err(text)?;
    send(
        &mut session,
        WorkKind::Bundle,
        &bundle,
        &[10],
        "policy bundle 2 from the owner",
        &mut kept,
    )?;
    let older = policy(1, "registry.example.com")?
        .to_bytes()
        .map_err(text)?;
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
    if let Some(folder) = folder {
        let folder = Path::new(folder);
        std::fs::write(folder.join("receipts.bin"), &kept).map_err(text)?;
        std::fs::write(folder.join("report-key.pub"), format!("{report_key}\n")).map_err(text)?;
        say("wrote the receipts and the node's report key");
    }
    // Enrolled again while it runs: the agent is restarted, says BYE, and comes back with the
    // new certificate.
    let old = session.certificate.clone();
    let _ = enrol(&ca, true, "registry.example.com")?;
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
fn connect(again: bool, registry: &str) -> Result<(Horizon, Session), String> {
    let ca = Ca::new().map_err(fault)?;
    let listen = Listen {
        port: PORT,
        ..Listen::default()
    };
    let horizon = Horizon::new(&ca, &listen).map_err(fault)?;
    enrol(&ca, again, registry)?;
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
        protocol: 1,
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

fn image(reference: &str) -> Result<Image, String> {
    match Scalar::Image.parse(reference) {
        Ok(Value::Image(image)) => Ok(image),
        _ => Err(format!("not an image: {reference}")),
    }
}

/// An intent for the app `whoami`, signed by both admins.
fn whoami(
    session: &mut Session,
    number: u32,
    generation: u32,
    action: Action,
    what: &str,
) -> Result<(), String> {
    let item = whoami_intent(number, generation, action)?;
    send(
        session,
        WorkKind::Intent,
        &item,
        &[1, 2],
        what,
        &mut Vec::new(),
    )
}

fn whoami_intent(number: u32, generation: u32, action: Action) -> Result<Vec<u8>, String> {
    Intent {
        id: format!("7k2f9qxm4a8b6c3d5e1g0h3{number:03}"),
        node: NODE.to_owned(),
        app: "whoami".to_owned(),
        environment: "production".to_owned(),
        generation,
        created: now() - 5,
        expires: now() + 900,
        proposer: "admin-dev".to_owned(),
        action,
        reason: "A lab test".to_owned(),
    }
    .to_bytes()
    .map_err(text)
}

fn deploy(reference: &str, container_port: u16) -> Result<Action, String> {
    Ok(Action::Deploy(Deploy {
        image: image(reference)?,
        port: container_port,
        health: Health::Http("/".to_owned()),
        health_wait: Some(10),
        memory_mb: Some(128),
        cpu_millis: Some(500),
    }))
}

/// What answers on the app's port: the first line of its answer to a `GET`.
fn answers(port: u16) -> String {
    let line = || -> std::io::Result<String> {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream.write_all(b"GET / HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n")?;
        let mut answer = String::new();
        std::io::Read::read_to_string(&mut stream, &mut answer)?;
        Ok(answer.lines().next().unwrap_or_default().to_owned())
    };
    line().unwrap_or_else(|e| format!("nothing: {e}"))
}

/// Reads a report and says what it holds of its apps.
fn apps_of(session: &mut Session) -> Result<(), String> {
    let read = Read {
        id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
        logs: false,
        app: None,
        lines: None,
        since: None,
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
        say(&format!(
            "report: app {} generation {} {} on 127.0.0.1:{}, image {}...",
            app.name,
            app.generation,
            app.state,
            app.port.unwrap_or_default(),
            app.image.to_string().get(..48).unwrap_or_default(),
        ));
    }
    Ok(())
}

/// Stops the new version once, as soon as the app's unit holds it: a failure after the switch.
fn break_after_switch(digest: &str) -> std::thread::JoinHandle<()> {
    let digest = digest.to_owned();
    std::thread::spawn(move || {
        let user = sha256(b"whoami").map(|h| app_user(&h)).unwrap_or_default();
        let unit = "starwalk-whoami.service";
        let until = std::time::Instant::now() + Duration::from_secs(60);
        while std::time::Instant::now() < until {
            let text = std::fs::read_to_string(format!("/etc/systemd/user/{unit}"));
            if text.is_ok_and(|t| t.contains(&digest)) {
                std::thread::sleep(Duration::from_millis(900));
                let machine = format!("--machine={user}@.host");
                let _ = std::process::Command::new("/usr/bin/systemctl")
                    .args(["--user", &machine, "stop", unit])
                    .status();
                say("(the new version was stopped from outside, after the switch)");
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    })
}

/// Deploys the sample app with rootless Podman and takes it through its refusals.
fn apps(first: u32) -> Result<(), String> {
    let (_horizon, mut session) = connect(true, "docker.io")?;
    let started = std::time::Instant::now();
    whoami(
        &mut session,
        first + 1,
        first,
        deploy(WHOAMI_OLD, 80)?,
        "deploy v1.10.2",
    )?;
    say(&format!(
        "  took {} s; 127.0.0.1:20000 says {}",
        started.elapsed().as_secs(),
        answers(20_000)
    ));
    apps_of(&mut session)?;
    whoami(
        &mut session,
        first + 2,
        first + 1,
        deploy(ELSEWHERE, 80)?,
        "deploy from quay.io",
    )?;
    whoami(
        &mut session,
        first + 3,
        first + 1,
        deploy(WHOAMI_NEW, 8081)?,
        "deploy v1.10.3 with a port nothing listens on",
    )?;
    say(&format!("  127.0.0.1:20000 says {}", answers(20_000)));
    apps_of(&mut session)?;
    whoami(
        &mut session,
        first + 4,
        first + 2,
        deploy(WHOAMI_NEW, 80)?,
        "deploy v1.10.3",
    )?;
    apps_of(&mut session)?;
    let breaker = break_after_switch(WHOAMI_OLD.rsplit(':').next().unwrap_or_default());
    whoami(
        &mut session,
        first + 5,
        first + 3,
        deploy(WHOAMI_OLD, 80)?,
        "deploy v1.10.2 again, stopped after the switch",
    )?;
    let _ = breaker.join();
    say(&format!("  127.0.0.1:20000 says {}", answers(20_000)));
    apps_of(&mut session)?;
    Ok(())
}

/// What a program prints, or nothing.
fn printed(program: &str, args: &[&str]) -> String {
    std::process::Command::new(program)
        .args(args)
        .output()
        .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// Whether a process of the version on trial runs: one in the first check's unit.
fn on_trial_runs(user: &str) -> bool {
    printed("/usr/bin/pgrep", &["-u", user, "-x", "whoami"])
        .lines()
        .any(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .is_ok_and(|c| c.contains(".canary.service"))
        })
}

/// The app's bound, and what the kernel was told to take first of each version that runs.
fn bound_and_victims(user: &str) {
    let uid = printed("/usr/bin/id", &["-u", user]);
    let slice = format!("user-{uid}.slice");
    let max = printed(
        "/usr/bin/systemctl",
        &["show", &slice, "-p", "MemoryMax", "--value"],
    );
    let max: u64 = max.parse().unwrap_or(0);
    say(&format!("  the app's bound: {} MiB", max / 1024 / 1024));
    for pid in printed("/usr/bin/pgrep", &["-u", user, "-x", "whoami"]).lines() {
        let read = |file: &str| std::fs::read_to_string(format!("/proc/{pid}/{file}"));
        let on_trial = read("cgroup").is_ok_and(|c| c.contains(".canary.service"));
        say(&format!(
            "  the version {}: oom_score_adj {}",
            if on_trial { "on trial" } else { "that serves" },
            read("oom_score_adj").unwrap_or_default().trim(),
        ));
    }
}

/// A second delivery while an action runs, and the helper killed in it: what serves goes on, the
/// bound is set back, and the action's receipt is still written. Then a deploy as usual.
fn crash(first: u32) -> Result<(), String> {
    let (_horizon, mut session) = connect(true, "docker.io")?;
    let user = app_user(&sha256(b"whoami").map_err(text)?);
    whoami(
        &mut session,
        first + 1,
        first,
        deploy(WHOAMI_OLD, 80)?,
        "deploy v1.10.2",
    )?;
    bound_and_victims(&user);
    // A check that runs long: nothing listens on the port it asks for.
    let Action::Deploy(mut slow) = deploy(WHOAMI_NEW, 8081)? else {
        return Err("no deploy".to_owned());
    };
    slow.health_wait = Some(60);
    let item = whoami_intent(first + 2, first + 1, Action::Deploy(slow))?;
    let status = deliver(&mut session, WorkKind::Intent, &item, &[1, 2])?;
    say(&format!(
        "deploy v1.10.3 with a check that will take a minute: {status}"
    ));
    // The image is pulled first: wait until the version on trial runs.
    let until = std::time::Instant::now() + ACTION;
    while !on_trial_runs(&user) && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(500));
    }
    std::thread::sleep(Duration::from_secs(2));
    bound_and_victims(&user);
    send(
        &mut session,
        WorkKind::Intent,
        &item,
        &[1, 2],
        "the same again while it runs",
        &mut Vec::new(),
    )?;
    let kill = ["kill", "--signal=SIGKILL", "starwalk-node-priv.service"];
    printed("/usr/bin/systemctl", &kill);
    say("(the helper was killed in the middle of the check)");
    let receipt = stored(&mut session, &mut Vec::new())?;
    say(&format!(
        "receipt {}: {} ({}) for generation {}",
        receipt.rseq,
        receipt.result,
        receipt.code,
        receipt.generation.unwrap_or(0)
    ));
    std::thread::sleep(Duration::from_secs(3));
    say(&format!("  127.0.0.1:20000 says {}", answers(20_000)));
    bound_and_victims(&user);
    whoami(
        &mut session,
        first + 3,
        first + 2,
        deploy(WHOAMI_NEW, 80)?,
        "deploy v1.10.3 after it",
    )?;
    bound_and_victims(&user);
    let trial = Path::new("/etc/systemd/user/starwalk-whoami.canary.service");
    say(&format!("  a unit on trial is left: {}", trial.exists()));
    apps_of(&mut session)
}

/// Removes the sample app.
fn remove(generation: u32) -> Result<(), String> {
    let (_horizon, mut session) = connect(true, "docker.io")?;
    let read = Read {
        id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
        logs: true,
        app: Some("whoami".to_owned()),
        lines: Some(5),
        since: None,
    };
    session
        .send(Kind::Read, vec![read.to_bytes().map_err(text)?])
        .map_err(fault)?;
    let logs = session.expect(Kind::Logs, SOON).map_err(fault)?;
    let header = Logs::parse(logs.parts.first().ok_or("no logs")?).map_err(text)?;
    say(&format!("logs of whoami: {} lines", header.lines));
    for line in String::from_utf8_lossy(logs.parts.get(2).ok_or("no body")?).lines() {
        say(&format!("  | {line}"));
    }
    whoami(
        &mut session,
        generation,
        generation,
        Action::Remove,
        "remove whoami",
    )?;
    say(&format!("  127.0.0.1:20000 says {}", answers(20_000)));
    apps_of(&mut session)?;
    Ok(())
}

fn main() -> Result<(), String> {
    let argument = std::env::args().nth(1);
    // A node that knows the app needs a higher generation, and new intent ids with it.
    let given = std::env::args()
        .nth(2)
        .and_then(|text| text.parse::<u32>().ok());
    match argument.as_deref() {
        Some("apps") => apps(given.unwrap_or(1)),
        Some("crash") => crash(given.unwrap_or(1)),
        Some("remove") => remove(given.unwrap_or(100)),
        folder => run(folder),
    }
}
