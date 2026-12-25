//! `sw-ref`: the command line of the second reader.
//!
//! ```text
//! sw-ref examples --check [--from <dir>]     make the worked examples in memory and compare them
//!                                            byte for byte with docs/contracts/examples/
//! sw-ref examples --write <dir> [--from <dir>]  write them into a folder that is given
//! sw-ref checks [--from <dir>]               the checks of the phase 0 scripts, with their counts
//! sw-ref vectors --check [--dir <dir>]       compare tests/vectors/ with what this reader makes
//! sw-ref vectors --write [--dir <dir>]       make tests/vectors/ match it
//! sw-ref more <seed> <count>                 changed copies of the vectors, one line each, for
//!                                            `sw-check lines`
//! ```
//!
//! The exit status is 0 on success, 1 on any difference, and 2 for a command that is not understood.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use sw_ref::checks::{self, describe};
use sw_ref::examples::{self, Comparison};
use sw_ref::vectors;

const USAGE: &str = "usage:
  sw-ref examples --check [--from <dir>]
  sw-ref examples --write <dir> [--from <dir>]
  sw-ref checks [--from <dir>]
  sw-ref vectors --check [--dir <dir>] [--from <dir>]
  sw-ref vectors --write [--dir <dir>] [--from <dir>]
  sw-ref more <seed> <count> [--from <dir>]
  --from <dir> names the committed examples (default: docs/contracts/examples, found from here)
  --dir <dir> names the vectors folder (default: tests/vectors, found from here)
";

/// What the command line asked for.
struct Args {
    words: Vec<String>,
    from: Option<PathBuf>,
    dir: Option<PathBuf>,
}

fn parse_args() -> Option<Args> {
    let mut words = Vec::new();
    let mut from = None;
    let mut dir = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--from" => from = Some(PathBuf::from(args.next()?)),
            "--dir" => dir = Some(PathBuf::from(args.next()?)),
            _ => words.push(arg),
        }
    }
    Some(Args { words, from, dir })
}

fn out() -> std::io::Stdout {
    std::io::stdout()
}

fn err() -> std::io::Stderr {
    std::io::stderr()
}

fn say(line: &str) {
    // a closed pipe is not a failure of the check
    let _ = writeln!(out(), "{line}");
}

fn warn(line: &str) {
    let _ = writeln!(err(), "{line}");
}

fn usage() -> ExitCode {
    let _ = write!(err(), "{USAGE}");
    ExitCode::from(2)
}

fn examples_dir(args: &Args) -> Option<PathBuf> {
    let dir = args.from.clone().or_else(examples::locate);
    if dir.is_none() {
        warn("cannot find docs/contracts/examples: run this inside the repository, or give --from");
    }
    dir
}

fn print_comparison(c: &Comparison) {
    if let Some(e) = &c.build_error {
        say(&format!("the examples could not be made: {}", describe(e)));
    }
    for path in &c.differ {
        say(&format!("differs: {path}"));
    }
    for path in &c.missing {
        say(&format!("missing: {path}"));
    }
    for path in &c.unknown {
        say(&format!("not known to sw-ref: {path}"));
    }
    for (path, why) in &c.fixed_bad {
        say(&format!("fixed file failed its check: {path}: {why}"));
    }
    say(&format!(
        "examples: {} made again byte for byte, {} differ, {} missing, {} not known, {} of {} fixed files checked",
        c.same.len(),
        c.differ.len(),
        c.missing.len(),
        c.unknown.len(),
        c.fixed_ok.len(),
        c.fixed_ok.len() + c.fixed_bad.len(),
    ));
}

fn run() -> ExitCode {
    let Some(args) = parse_args() else {
        return usage();
    };
    let words: Vec<&str> = args.words.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["examples", "--check"] => {
            let Some(dir) = examples_dir(&args) else {
                return ExitCode::from(2);
            };
            let c = examples::compare(&dir);
            print_comparison(&c);
            ExitCode::from(u8::from(!c.is_clean()))
        }
        ["examples", "--write", target] => {
            let Some(from) = examples_dir(&args) else {
                return ExitCode::from(2);
            };
            match examples::write_all(&from, &PathBuf::from(target)) {
                Ok(n) => {
                    say(&format!("wrote {n} files into {target}"));
                    ExitCode::SUCCESS
                }
                Err(Some(e)) => {
                    warn(&format!("nothing written: {}", describe(&e)));
                    ExitCode::from(1)
                }
                Err(None) => {
                    warn("a file could not be written");
                    ExitCode::from(1)
                }
            }
        }
        ["checks"] => {
            let Some(dir) = examples_dir(&args) else {
                return ExitCode::from(2);
            };
            let report = checks::run_all(&dir);
            for line in &report.lines {
                say(line);
            }
            say(&format!(
                "checks: {} lines, {} failures",
                report.lines.len(),
                report.failures.len()
            ));
            ExitCode::from(u8::from(!report.is_ok()))
        }
        ["vectors", mode @ ("--check" | "--write")] => run_vectors(&args, *mode == "--write"),
        ["more", seed, count] => match (seed.parse(), count.parse()) {
            (Ok(seed), Ok(count)) => run_more(&args, seed, count),
            _ => usage(),
        },
        _ => usage(),
    }
}

fn run_more(args: &Args, seed: u64, count: usize) -> ExitCode {
    let Some(from) = examples_dir(args) else {
        return ExitCode::from(2);
    };
    let set = match vectors::generate(&from) {
        Ok(set) => set,
        Err(why) => {
            warn(&format!("the vectors could not be made: {why}"));
            return ExitCode::from(1);
        }
    };
    let mut out = std::io::BufWriter::new(out().lock());
    let mut written = Ok(());
    vectors::more::lines(&set, seed, count, |line| {
        if written.is_ok() {
            written = writeln!(out, "{line}");
        }
    });
    match written.and_then(|()| out.flush()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            warn(&format!("the lines could not be written: {}", e.kind()));
            ExitCode::from(1)
        }
    }
}

fn run_vectors(args: &Args, write: bool) -> ExitCode {
    let Some(from) = examples_dir(args) else {
        return ExitCode::from(2);
    };
    let Some(dir) = args.dir.clone().or_else(vectors::locate) else {
        warn("cannot find tests/vectors: run this inside the repository, or give --dir");
        return ExitCode::from(2);
    };
    let set = match vectors::generate(&from) {
        Ok(set) => set,
        Err(why) => {
            warn(&format!("the vectors could not be made: {why}"));
            return ExitCode::from(1);
        }
    };
    if write {
        return match vectors::write(&dir, &set) {
            Ok((written, removed)) => {
                say(&format!(
                    "vectors: {} cases, {} bytes, {written} files written, {removed} removed",
                    set.cases.len(),
                    set.total_bytes()
                ));
                ExitCode::SUCCESS
            }
            Err(e) => {
                warn(&format!("a file could not be written: {}", e.kind()));
                ExitCode::from(1)
            }
        };
    }
    let diff = vectors::compare(&dir, &set);
    for path in &diff.differ {
        say(&format!("differs: {path}"));
    }
    for path in &diff.missing {
        say(&format!("missing: {path}"));
    }
    for path in &diff.extra {
        say(&format!("not made by sw-ref: {path}"));
    }
    say(&format!(
        "vectors: {} cases, {} files the same, {} differ, {} missing, {} not made by sw-ref",
        set.cases.len(),
        diff.same,
        diff.differ.len(),
        diff.missing.len(),
        diff.extra.len()
    ));
    ExitCode::from(u8::from(!diff.is_clean()))
}

fn main() -> ExitCode {
    run()
}
