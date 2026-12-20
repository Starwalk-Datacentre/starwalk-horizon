//! `starwalk-horizon-parse`: the parse process. A path unit starts it when the inbox changes, and it ends when
//! it has read what is there.

use std::io::{self, Write};
use std::process::ExitCode;

use sw_horizon::Layout;

const USAGE: &str = "usage: starwalk-horizon-parse run | version";

fn say(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

fn run(args: &[String]) -> Result<(), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["run"] => {
            let done = starwalk_horizon_parse::run(&Layout::system(), say)?;
            say(&format!(
                "read {}, set aside {}, left {}",
                done.stored, done.set_aside, done.left
            ));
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
