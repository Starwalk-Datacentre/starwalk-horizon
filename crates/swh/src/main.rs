//! `swh`.

use std::io::{self, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use swh::host::System;
use swh::paths::Paths;
use swh::report::Report;
use swh::{Fail, doctor, enrol, finish, golive, install, recover};

const USAGE: &str = "usage: swh <command>
  doctor                                 check this Horizon and say what to fix
  recover <person> [--reset-password]    a new access package for a person
  node revoke <name>                     cut a server off
  setup                                  a new setup link, while setup is unfinished
  version
Run by get.sh and by units: install <release folder>, golive, finish-setup, enrol-local";

fn say(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

fn run(args: &[String]) -> Option<Result<(), Fail>> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let paths = Paths::system();
    // Where `swh recover` leaves its file, said as a full path.
    let here = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut stdout = io::stdout();
    let tty = stdout.is_terminal();
    let mut out = Report::new(&mut stdout, tty);
    Some(match words.as_slice() {
        ["install", folder] => {
            install::install(&paths, &System, Path::new(folder), "a local file", &mut out)
        }
        ["install", folder, "--checked", what] => {
            install::install(&paths, &System, Path::new(folder), what, &mut out)
        }
        ["setup"] => install::setup_again(&paths, &System, &mut out),
        ["golive"] => golive::golive(&paths, &System, &mut out),
        ["finish-setup"] => finish::finish_setup(&paths, &System, &mut out),
        ["enrol-local"] => enrol::enrol_local(&paths, &System, &mut out),
        ["recover", person] => recover::recover(&paths, &System, person, false, &here, &mut out),
        ["recover", person, "--reset-password"] => {
            recover::recover(&paths, &System, person, true, &here, &mut out)
        }
        ["node", "revoke", name] => recover::node_revoke(&paths, &System, name, &mut out),
        ["doctor"] => doctor::doctor(&paths, &System, &mut out),
        ["version"] => {
            out.line(&format!("swh {}", env!("CARGO_PKG_VERSION")));
            Ok(())
        }
        _ => return None,
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Some(Ok(())) => ExitCode::SUCCESS,
        Some(Err(why)) => {
            say(&why.to_string());
            ExitCode::from(why.code())
        }
        None => {
            say(USAGE);
            ExitCode::from(64)
        }
    }
}
