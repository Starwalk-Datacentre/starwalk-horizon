//! `starwalk-horizon-issuer`: the issuer, started by systemd with its sockets (contract C10 8).

use std::io::{self, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: starwalk-horizon-issuer serve | version";

fn say(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

fn run(args: &[String]) -> Result<(), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["serve"] => serve(),
        ["version"] => io::stdout()
            .write_all(
                format!("starwalk-horizon-issuer {}\n", env!("CARGO_PKG_VERSION")).as_bytes(),
            )
            .map_err(|e| e.to_string()),
        _ => Err(USAGE.to_owned()),
    }
}

#[cfg(target_os = "linux")]
fn serve() -> Result<(), String> {
    linux::serve()
}

#[cfg(not(target_os = "linux"))]
fn serve() -> Result<(), String> {
    Err("the issuer runs on Linux only".to_owned())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use listenfd::ListenFd;
    use starwalk_horizon_issuer::{
        Door, Issuer, Layout, SocketPeers, StartOptions, SystemClock, Timing, Users, Words, words,
    };

    use super::say;

    /// The sockets that systemd handed over, told apart by their file names. The setup socket is there only
    /// while setup runs.
    fn sockets() -> Result<Vec<(Door, UnixListener)>, String> {
        let mut given = ListenFd::from_env();
        let mut found: Vec<(Door, UnixListener)> = Vec::new();
        for index in 0..given.len() {
            let listener = given
                .take_unix_listener(index)
                .map_err(|e| e.to_string())?
                .ok_or("a socket is missing")?;
            let address = listener.local_addr().map_err(|e| e.to_string())?;
            let name = address
                .as_pathname()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            let door =
                Door::from_socket(name).ok_or_else(|| format!("an unknown socket: {name}"))?;
            if found.iter().any(|(seen, _)| *seen == door) {
                return Err(format!("{name} was handed over twice"));
            }
            found.push((door, listener));
        }
        for needed in [Door::Clients, Door::Root] {
            if !found.iter().any(|(door, _)| *door == needed) {
                return Err(format!("systemd must hand over {}", needed.socket()));
            }
        }
        Ok(found)
    }

    pub(super) fn serve() -> Result<(), String> {
        let users = Users::system()?;
        let words = Words::parse(words::EMBEDDED).map_err(|e| e.to_string())?;
        let sockets = sockets()?;
        let issuer = Issuer::start(StartOptions {
            layout: Layout::system(),
            credentials: std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from),
            clock: Arc::new(SystemClock::new()),
            words: Arc::new(words),
            log: say,
        })?;
        // Registered before anything is served, so that a stop is never lost.
        let stop = Arc::new(AtomicBool::new(false));
        signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone())
            .map_err(|e| format!("cannot catch SIGTERM: {e}"))?;
        let handle = starwalk_horizon_issuer::serve(
            Arc::new(issuer),
            users,
            Arc::new(SocketPeers),
            sockets,
            Timing::default(),
            say,
        )
        .map_err(|e| e.to_string())?;
        say("serving");
        handle.serve_until(&stop);
        say("stopped");
        Ok(())
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            say(&why);
            ExitCode::from(if why == USAGE { 64 } else { 1 })
        }
    }
}
