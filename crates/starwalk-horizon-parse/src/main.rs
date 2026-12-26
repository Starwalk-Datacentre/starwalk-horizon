//! `starwalk-horizon-parse`: the parse process. A path unit starts it when the inbox changes, and it ends when
//! it has read what is there.

use std::io::{self, Write};
use std::process::ExitCode;
use std::time::Duration;

use sw_horizon::Layout;

/// How long it stays when something is wrong on this host and files wait: the path unit starts it again as soon as it
/// ends, and has no limit.
const AGAIN: Duration = Duration::from_secs(5);

const USAGE: &str = "usage: starwalk-horizon-parse run | version";

fn say(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

fn run(args: &[String]) -> Result<(), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["run"] => {
            let done = starwalk_horizon_parse::run(&Layout::system(), say)
                .inspect_err(|_| std::thread::sleep(AGAIN))?;
            say(&format!(
                "read {}, set aside {}, left {}",
                done.stored, done.set_aside, done.left
            ));
            if done.left > 0 {
                std::thread::sleep(AGAIN);
            }
            Ok(())
        }
        ["version"] => io::stdout()
            .write_all(format!("starwalk-horizon-parse {}\n", env!("CARGO_PKG_VERSION")).as_bytes())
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
