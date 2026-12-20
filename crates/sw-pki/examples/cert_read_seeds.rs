//! Writes the seeds of the fuzz target `cert_read` (contract C7 14): one certificate of each kind that Horizon
//! makes, as DER. They hold public data only.
//!
//! `cargo run -p sw-pki --example cert_read_seeds -- tests/fuzz-seeds/cert_read`
#![allow(clippy::print_stderr)]

use std::path::PathBuf;
use std::process::ExitCode;

use sw_pki::{Address, Authority, Issued};

const NOW: i64 = 1_797_600_000;

fn write(dir: &std::path::Path, name: &str, der: &[u8]) -> Result<(), String> {
    std::fs::write(dir.join(name), der).map_err(|e| format!("{name}: {e}"))
}

fn run(dir: &std::path::Path) -> Result<(), String> {
    let by_name = Address::parse("horizon.example.com").map_err(|e| e.to_string())?;
    let by_ip = Address::parse("10.0.0.5").map_err(|e| e.to_string())?;
    let access =
        Authority::create_access("example-org", &by_name, NOW).map_err(|e| e.to_string())?;
    let access_ip =
        Authority::create_access("example-org", &by_ip, NOW).map_err(|e| e.to_string())?;
    let agent = Authority::create_agent("example-org", NOW).map_err(|e| e.to_string())?;
    let person = |authority: &Authority, name: &str| -> Result<Issued, String> {
        authority.person(name, NOW).map_err(|e| e.to_string())
    };
    write(dir, "access-root.der", access.cert_der())?;
    write(dir, "access-root-ip.der", access_ip.cert_der())?;
    write(dir, "agent-root.der", agent.cert_der())?;
    write(dir, "person.der", &person(&access, "admin-ops")?.cert_der)?;
    write(
        dir,
        "person-ip.der",
        &person(&access_ip, "admin-ops")?.cert_der,
    )?;
    write(
        dir,
        "people-listener.der",
        &access
            .people_listener(NOW)
            .map_err(|e| e.to_string())?
            .cert_der,
    )?;
    write(
        dir,
        "node.der",
        &agent
            .node("web-1", &[7u8; 32], NOW)
            .map_err(|e| e.to_string())?
            .cert_der,
    )?;
    write(
        dir,
        "agent-listener.der",
        &agent
            .agent_listener(&by_ip, NOW)
            .map_err(|e| e.to_string())?
            .cert_der,
    )
}

fn main() -> ExitCode {
    let Some(dir) = std::env::args().nth(1).map(PathBuf::from) else {
        eprintln!("usage: cert_read_seeds <folder>");
        return ExitCode::from(64);
    };
    match run(&dir) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}
