//! `swh`.

use std::io::{self, IsTerminal as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use swh::host::System;
use swh::paths::Paths;
use swh::report::Report;
use swh::{
    Fail, backup, doctor, enrol, finish, golive, install, recover, restore, trial, uninstall,
    upgrade,
};

const USAGE: &str = "usage: swh <command>
  doctor                                 check this Horizon and say what to fix
  recover <person> [--reset-password]    a new access package for a person
  node revoke <name>                     cut a server off
  software-keys on --person <name> --key <line>
                                         let a person approve with a software key, for a trial
  software-keys off                      take security keys only again
  backup --output <file>                 everything a restore needs, in one encrypted file
  restore --input <file> [--verify-only] put a backup back, or only check it
  upgrade [version]                      a newer release, checked as get.sh checks it
  upgrade --rollback                     back to the release before
  uninstall [--dry-run] [--purge]        remove the software, or with --purge its data too
  setup                                  a new setup link, while setup is unfinished
  version
Run by get.sh, units and upgrades: install <release folder>, golive, finish-setup, enrol-local, apply <release folder>";

fn say(line: &str) {
    let _ = writeln!(io::stderr(), "{line}");
}

/// A flag that is set when a stop is asked for, so that a long command can put things back before it ends.
fn stop_asked() -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    for signal in [
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGHUP,
    ] {
        // Without the handler the signal ends the program, as before.
        let _ = signal_hook::flag::register(signal, Arc::clone(&stop));
    }
    stop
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
        ["software-keys", "on", "--person", person, "--key", line]
        | ["software-keys", "on", "--key", line, "--person", person] => {
            trial::on(&paths, &System, person, line, &mut out)
        }
        ["software-keys", "off"] => trial::off(&paths, &System, &mut out),
        ["backup", "--output", file] => {
            backup::backup(&paths, &System, Path::new(file), &stop_asked(), &mut out)
        }
        ["restore", "--input", file] => restore::restore(
            &paths,
            &System,
            Path::new(file),
            false,
            &stop_asked(),
            &mut out,
        ),
        ["restore", "--input", file, "--verify-only"] => restore::restore(
            &paths,
            &System,
            Path::new(file),
            true,
            &stop_asked(),
            &mut out,
        ),
        ["upgrade"] => upgrade::upgrade(
            &paths,
            &System,
            &sw_release::Installed,
            None,
            &stop_asked(),
            &mut out,
        ),
        ["upgrade", "--rollback"] => upgrade::rollback(&paths, &System, &stop_asked(), &mut out),
        ["upgrade", version] if !version.starts_with('-') => upgrade::upgrade(
            &paths,
            &System,
            &sw_release::Installed,
            Some(version),
            &stop_asked(),
            &mut out,
        ),
        ["apply", folder] => {
            // A stop asked for while this runs would leave the release half in place, so it is let finish.
            let _stop = stop_asked();
            upgrade::apply(
                &paths,
                &System,
                Path::new(folder),
                env!("CARGO_PKG_VERSION"),
                &mut out,
            )
        }
        ["uninstall", options @ ..]
            if options.iter().all(|o| ["--dry-run", "--purge"].contains(o)) =>
        {
            uninstall::uninstall(
                &paths,
                &System,
                options.contains(&"--dry-run"),
                options.contains(&"--purge"),
                &mut out,
            )
        }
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
