//! The checks and generators of this repository, in Rust (CLAUDE.md: everything we write is Rust).
//!
//! Run them as `cargo xtask <command>`. The standard library only: it builds in a second and has
//! nothing to audit. Each command does what a shell or Python script did before, and its file says so.

mod budgets;
mod ci;
mod deps;
mod docs_style;
mod fuzz;
mod guide;
mod icons;
mod names;
mod out;
mod package;
mod release_checks;
mod secrets;

use std::process::ExitCode;

const USAGE: &str = "usage: cargo xtask <command>
  ci [--fast]                      everything CI runs, in order, stopping at the first failure
  docs-style                       the writing rules for the docs
  guide                            the guide's links, form and entries, against the source
  no-secrets                       no private key in the tree
  names [--step 1.N] [--report]    every test and fuzz name that the contracts give must exist
  budgets <dir>                    size and static link budgets of the release binaries in <dir>
  package [--auditable]            the release files that this machine builds, into target/package/
  release-version                  for the release workflow: a tag is on main and is the version
  release-verify <dir> [--unsigned]  the files of a release, checked as a person would check them
  deps                             the second reader stays independent, and the node programs
                                   gain no crates
  icons <dir>                      the icons of apps, from an unpacked release of Simple Icons or lucide-static
  fuzz [--seconds N] [target...]   every fuzz target for N seconds each (60), seeded from the
                                   test vectors. Needs the pinned nightly and cargo-fuzz, so it
                                   is not part of ci";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (command, rest) = match args.split_first() {
        Some((command, rest)) => (command.as_str(), rest),
        None => {
            out::warn(USAGE);
            return ExitCode::from(64);
        }
    };
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    if std::env::set_current_dir(&root).is_err() {
        out::warn("cannot enter the repository folder");
        return ExitCode::from(2);
    }
    let code = match command {
        "ci" => ci::run(rest),
        "docs-style" => docs_style::run(),
        "guide" => guide::run(),
        "no-secrets" => secrets::run(),
        "names" => names::run(rest),
        "budgets" => budgets::run(rest),
        "package" => package::run(rest),
        "release-version" => release_checks::version(rest),
        "release-verify" => release_checks::verify(rest),
        "deps" => deps::run(),
        "icons" => icons::run(rest),
        "fuzz" => fuzz::run(rest),
        _ => {
            out::warn(USAGE);
            64
        }
    };
    ExitCode::from(code)
}
