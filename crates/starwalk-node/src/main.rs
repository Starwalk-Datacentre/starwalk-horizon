//! `starwalk-node`: the node agent.

use std::io::Write;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use starwalk_node::config::{Paths, Timing};
use starwalk_node::run::{Agent, Protocol};

fn say(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

fn version() -> (u16, u16, u16) {
    let mut parts = env!("CARGO_PKG_VERSION")
        .split('.')
        .map(|p| p.parse().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next()) {
        (None, None) => {
            let agent = Agent {
                protocol: Protocol::One,
                paths: Paths::system(),
                timing: Timing::default(),
                version: version(),
                log: say,
            };
            // On SIGTERM the session says BYE and the agent leaves.
            let stop = Arc::new(AtomicBool::new(false));
            if let Err(error) =
                signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone())
            {
                say(&format!("cannot catch SIGTERM: {error}"));
                return ExitCode::from(1);
            }
            agent.run(&stop);
            say("stopped");
            ExitCode::SUCCESS
        }
        (Some("version"), None) => {
            let line = format!("starwalk-node {}\n", env!("CARGO_PKG_VERSION"));
            match std::io::stdout().write_all(line.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::from(1),
            }
        }
        _ => {
            say("usage: starwalk-node [version]");
            ExitCode::from(64)
        }
    }
}
