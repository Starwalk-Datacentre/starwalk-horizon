//! Drives a real helper on a lab machine, under systemd, as `sw` and the agent will. The keys are
//! test keys that stand in for security keys, so it is for machines that hold nothing of value.
//!
//! ```text
//! lab enrol      as root: enrol the node with a policy of two signers and an owner key
//! lab agent      as swn-agent: a report, decisions, a bundle and reads, on the agent's socket
//! lab root       as swn-agent: root's socket must refuse the agent
//! ```

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use starwalk_node_priv::client;
use sw_docs::hcall::{Hcall, Verb};
use sw_docs::policy::{Environment, Policy, Signer, Star};
use sw_docs::{Action, Deploy, Intent, OwnerFile, Receipt, Report};
use sw_sig::{Namespace, sha256};
use sw_testkit::TestKey;
use sw_text::{Health, Image};

const NODE: &str = "app-1";
const AGENT: &str = "/run/starwalk-node/priv.sock";
const ROOT: &str = "/run/starwalk-node/root.sock";

fn say(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The keys of the two signers, admin-lead and admin-dev, and of the owner.
fn key(seed: u8) -> Result<TestKey, String> {
    TestKey::new(seed).map_err(|e| e.0.to_owned())
}

fn policy(version: u32) -> Result<Policy, String> {
    let signer = |person: &str, seed: u8| -> Result<Signer, String> {
        Ok(Signer {
            person: person.to_owned(),
            keys: vec![key(seed)?.hardware().map_err(|e| e.0)?],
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

fn ask(
    socket: &str,
    verb: Verb,
    call: &Hcall,
    parts: Vec<Vec<u8>>,
) -> Result<Vec<Vec<u8>>, String> {
    client::call(Path::new(socket), verb, call, parts)
}

fn enrol() -> Result<(), String> {
    let call = Hcall {
        node: Some(NODE.to_owned()),
        ..Hcall::default()
    };
    let begun = ask(ROOT, Verb::EnrolBegin, &call, Vec::new())?;
    say(&format!(
        "enrol-begin: proof of {} bytes, signed by the new TLS key",
        begun.get(1).map_or(0, Vec::len)
    ));
    let conf = format!(
        "format = starwalk-nodeconf\nversion = 1\nnode = {NODE}\nhorizon = 10.0.0.5\n\
         agent_port = 9443\n"
    );
    // Stands in for the certificate that the issuer will make in step 1.4.
    let certificate = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_vec();
    let owner = OwnerFile {
        required: 1,
        keys: vec![key(10)?.hardware().map_err(|e| e.0)?],
    };
    let parts = vec![
        conf.into_bytes(),
        certificate.clone(),
        certificate,
        owner.to_bytes().map_err(|e| e.to_string())?,
        policy(1)?.to_bytes().map_err(|e| e.to_string())?,
    ];
    let call = Hcall {
        owner: Some(true),
        ..Hcall::default()
    };
    ask(ROOT, Verb::EnrolFinish, &call, parts)?;
    say("enrol-finish: ok");
    let key = ask(ROOT, Verb::Key, &Hcall::default(), Vec::new())?;
    say(&format!(
        "key: {}",
        String::from_utf8_lossy(key.get(1).map_or(&[], Vec::as_slice)).trim_end()
    ));
    Ok(())
}

fn report() -> Result<Report, String> {
    let call = Hcall {
        cert_expires: Some(now() + 90 * 86_400),
        ..Hcall::default()
    };
    let parts = ask(AGENT, Verb::Report, &call, Vec::new())?;
    Report::parse(parts.get(1).ok_or("no report")?).map_err(|e| e.to_string())
}

fn intent(number: u32, generation: u32, action: Action) -> Result<Vec<u8>, String> {
    Intent {
        id: format!("7k2f9qxm4a8b6c3d5e1g0h2{number:03}"),
        node: NODE.to_owned(),
        app: "shop".to_owned(),
        environment: "production".to_owned(),
        generation,
        created: now(),
        expires: now() + 600,
        proposer: "admin-dev".to_owned(),
        action,
        reason: "A lab test".to_owned(),
    }
    .to_bytes()
    .map_err(|e| e.to_string())
}

fn deploy() -> Action {
    Action::Deploy(Deploy {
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
    })
}

fn decide(item: &[u8], seeds: &[u8], bundle: bool) -> Result<String, String> {
    let namespace = if bundle {
        Namespace::Policy
    } else {
        Namespace::Intent
    };
    let mut parts = vec![item.to_vec()];
    for &seed in seeds {
        parts.push(
            key(seed)?
                .sign_hardware(namespace, item, 0x01, 1)
                .map_err(|e| e.0)?,
        );
    }
    let call = Hcall {
        kind: Some(if bundle { "bundle" } else { "intent" }.to_owned()),
        ..Hcall::default()
    };
    let answer = ask(AGENT, Verb::Decide, &call, parts)?;
    match answer.get(1) {
        None => Ok("accepted".to_owned()),
        Some(receipt) => {
            let receipt = Receipt::parse(receipt).map_err(|e| e.to_string())?;
            Ok(format!("{} ({})", receipt.result, receipt.code))
        }
    }
}

/// The receipt that the end of an accepted intent's action writes.
fn ended(item: &[u8]) -> Result<String, String> {
    let call = Hcall {
        digest: Some(sha256(item).map_err(|e| e.to_string())?),
        ..Hcall::default()
    };
    let until = Instant::now() + Duration::from_secs(10);
    loop {
        match ask(AGENT, Verb::Find, &call, Vec::new()) {
            Ok(parts) => {
                let receipt =
                    Receipt::parse(parts.get(1).ok_or("no receipt")?).map_err(|e| e.to_string())?;
                // Until the action ends, the newest receipt of the item is an earlier refusal.
                if receipt.result != "refused" || Instant::now() >= until {
                    return Ok(format!("{} ({})", receipt.result, receipt.code));
                }
            }
            Err(code) if Instant::now() >= until => return Err(code),
            Err(_) => {}
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn agent() -> Result<(), String> {
    let first = report()?;
    say(&format!(
        "report: state {}, receipts {}, policy {} from {}, clock synced {}",
        first.state, first.rseq, first.policy_version, first.policy_source, first.clock_synced
    ));
    say(&format!(
        "        {} | {} {} | {} | cpu {} mem {} disk {}",
        first.os,
        first.kernel,
        first.arch,
        first.runtime,
        first.cpu_percent,
        first.memory_percent,
        first.disk_percent
    ));
    let item = intent(1, 1, deploy())?;
    say(&format!(
        "deploy, one signature: {}",
        decide(&item, &[1], false)?
    ));
    say(&format!(
        "deploy, two signatures: {}",
        decide(&item, &[1, 2], false)?
    ));
    say(&format!("    when the action ended: {}", ended(&item)?));
    say(&format!(
        "the same again: {}",
        decide(&item, &[1, 2], false)?
    ));
    let bundle = policy(2)?.to_bytes().map_err(|e| e.to_string())?;
    say(&format!(
        "bundle 2, signed by the owner: {}",
        decide(&bundle, &[10], true)?
    ));
    let older = policy(1)?.to_bytes().map_err(|e| e.to_string())?;
    say(&format!("bundle 1 again: {}", decide(&older, &[10], true)?));
    let last = report()?;
    say(&format!(
        "report: seq {} -> {}, receipts {}, policy {} from {}",
        first.seq, last.seq, last.rseq, last.policy_version, last.policy_source
    ));
    let wrong = ask(AGENT, Verb::Key, &Hcall::default(), Vec::new());
    say(&format!("root's verb on the agent's socket: {wrong:?}"));
    Ok(())
}

fn root_as_agent() -> Result<(), String> {
    match UnixStream::connect(ROOT) {
        Ok(_) => Err("the agent reached root's socket".to_owned()),
        Err(error) => {
            say(&format!("root's socket: {error}"));
            Ok(())
        }
    }
}

fn main() -> Result<(), String> {
    match std::env::args().nth(1).as_deref() {
        Some("enrol") => enrol(),
        Some("agent") => agent(),
        Some("root") => root_as_agent(),
        _ => Err("usage: lab enrol | agent | root".to_owned()),
    }
}
