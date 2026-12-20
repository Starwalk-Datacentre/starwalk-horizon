//! `starwalk-horizon-agent`: the agent listener, started by systemd.

use std::io::{self, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use starwalk_horizon_agent::{Options, start};
use sw_docs::Config;
use sw_horizon::Layout;

const USAGE: &str = "usage: starwalk-horizon-agent run | version";

fn say(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

fn config(layout: &Layout) -> Result<Config, String> {
    let bytes = sw_files::read(&layout.config, 2048)
        .map_err(|e| format!("{}: {e}", layout.config.display()))?
        .ok_or_else(|| format!("{} is missing", layout.config.display()))?;
    Config::parse(&bytes).map_err(|r| format!("{}: {}", layout.config.display(), r.code()))
}

fn serve() -> Result<(), String> {
    let layout = Layout::system();
    let port = config(&layout)?.agent_port;
    let options =
        |ip: std::net::IpAddr| Options::new(layout.clone(), SocketAddr::new(ip, port), say);
    // Every address of the host. On Linux the IPv6 socket takes IPv4 too; a host without IPv6 gets IPv4.
    let handle = start(options(Ipv6Addr::UNSPECIFIED.into()))
        .or_else(|_| start(options(Ipv4Addr::UNSPECIFIED.into())))?;
    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, stop.clone())
        .map_err(|e| format!("cannot catch SIGTERM: {e}"))?;
    say(&format!("listening on port {port}"));
    // The unit is `Type=notify`: it is up once the port is open, and not before.
    if let Err(why) = sw_horizon::notify::ready() {
        say(&format!("cannot tell systemd that this is ready: {why}"));
    }
    while !stop.load(Ordering::SeqCst) && !handle.ended() {
        std::thread::sleep(Duration::from_millis(100));
    }
    handle.stop();
    say("stopped");
    Ok(())
}

fn run(args: &[String]) -> Result<(), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["run"] => serve(),
        ["version"] => io::stdout()
            .write_all(format!("starwalk-horizon-agent {}\n", env!("CARGO_PKG_VERSION")).as_bytes())
            .map_err(|e| e.to_string()),
        _ => Err(USAGE.to_owned()),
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
