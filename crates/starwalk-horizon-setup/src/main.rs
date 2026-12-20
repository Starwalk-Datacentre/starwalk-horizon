//! `starwalk-horizon-setup`: the setup program, started by systemd.

use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use starwalk_horizon_setup::host::SystemProbes;
use starwalk_horizon_setup::{Options, Outcome, start};
use sw_horizon::Layout;

const USAGE: &str = "usage: starwalk-horizon-setup run | version";
/// The port of setup, on the loopback only (C9 8).
const PORT: u16 = 7443;

fn say(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

fn serve() -> Result<Outcome, String> {
    let layout = Layout::system();
    if layout.setup_done().exists() {
        return Err("setup has finished, and does not start again".to_owned());
    }
    // The node programs of this release are beside this one.
    let programs = std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(PathBuf::from))
        .ok_or("cannot tell where this program is")?;
    let handle = start(Options {
        layout,
        address: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), PORT),
        probes: Arc::new(SystemProbes { programs }),
        log: say,
    })?;
    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone())
        .map_err(|e| format!("cannot catch SIGTERM: {e}"))?;
    say(&format!("setup is listening on 127.0.0.1:{PORT}"));
    while !stop.load(Ordering::SeqCst) && !handle.ended() {
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(if handle.ended() {
        handle.wait()
    } else {
        handle.stop()
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = match words.as_slice() {
        ["run"] => serve(),
        ["version"] => {
            let line = format!("starwalk-horizon-setup {}\n", env!("CARGO_PKG_VERSION"));
            return match io::stdout().write_all(line.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        _ => Err(USAGE.to_owned()),
    };
    match outcome {
        // Only a finished setup is finished off by `swh finish-setup`, which also wants the finish file.
        Ok(Outcome::Finished | Outcome::Stopped) => ExitCode::SUCCESS,
        Ok(Outcome::Refused) => ExitCode::FAILURE,
        Err(why) => {
            say(&why);
            ExitCode::from(if why == USAGE { 64 } else { 1 })
        }
    }
}
