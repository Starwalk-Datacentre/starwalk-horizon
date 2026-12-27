//! `starwalk-node-lookup`: asks a registry one question for the helper, and ends.

use std::io::{self, Write};
use std::process::ExitCode;

const USAGE: &str = "usage: starwalk-node-lookup serve | version";

fn say(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

/// Takes one connection from the socket that systemd hands over. systemd starts the program again for the next one.
#[cfg(target_os = "linux")]
fn serve() -> Result<(), String> {
    let listener = listenfd::ListenFd::from_env()
        .take_unix_listener(0)
        .map_err(|e| e.to_string())?
        .ok_or("the socket is missing: systemd starts this program")?;
    let (stream, _) = listener.accept().map_err(|e| e.to_string())?;
    let caller = rustix::net::sockopt::socket_peercred(&stream).map_err(|e| e.to_string())?;
    if !caller.uid.is_root() {
        return Err("denied: a caller of the wrong user".to_owned());
    }
    starwalk_node_lookup::serve::one(stream, starwalk_node_lookup::answer).map_err(str::to_owned)
}

#[cfg(not(target_os = "linux"))]
fn serve() -> Result<(), String> {
    Err("the lookup runs on Linux only".to_owned())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let done = match words.as_slice() {
        ["serve"] => serve(),
        ["version"] => io::stdout()
            .write_all(format!("starwalk-node-lookup {}\n", env!("CARGO_PKG_VERSION")).as_bytes())
            .map_err(|e| e.to_string()),
        _ => {
            say(USAGE);
            return ExitCode::from(64);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            say(&why);
            ExitCode::FAILURE
        }
    }
}
