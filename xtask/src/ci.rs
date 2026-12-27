//! What CI runs, run locally: `cargo xtask ci [--fast]`. This replaces tests/ci.sh. It stops at the
//! first failure. `--fast` skips `cargo audit` (it fetches the advisory database) and the release
//! build.

use crate::out::{say, warn};
use crate::{budgets, deps, docs_style, guide, names, secrets};
use std::process::Command;

pub(crate) fn run(args: &[String]) -> u8 {
    let fast = match args {
        [] => false,
        [one] if one == "--fast" => true,
        _ => {
            warn("usage: cargo xtask ci [--fast]");
            return 64;
        }
    };

    let mut steps: Vec<(&str, Step)> = vec![
        ("no private keys in the tree", Step::Run(secrets::run)),
        ("docs style", Step::Run(docs_style::run)),
        ("the guide", Step::Run(guide::run)),
        ("dependency rules", Step::Run(deps::run)),
        ("rustfmt", Step::Cargo(&["fmt", "--all", "--check"])),
        (
            "clippy",
            Step::Cargo(&[
                "clippy",
                "--locked",
                "--workspace",
                "--all-targets",
                "--all-features",
                "--",
                "-D",
                "warnings",
            ]),
        ),
        (
            "tests",
            Step::Cargo(&["test", "--locked", "--workspace", "--all-features"]),
        ),
        ("cargo deny", Step::Cargo(&["deny", "--locked", "check"])),
    ];
    if !fast {
        steps.push(("cargo audit", Step::Cargo(&["audit", "--deny", "warnings"])));
    }
    steps.push(("named tests (report)", Step::Names));
    let target = static_target();
    if !fast {
        // Every program is built on its own: cargo unifies features in one build, and legacy-des
        // (spike S3) must not reach the node programs. Programs are added here as they appear.
        steps.push(("release build of each program", Step::Release(target)));
        steps.push(("budgets", Step::Budgets));
    }

    let built_in = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".to_string());
    let below = |profile: &str| match target {
        Some(target) => format!("{built_in}/{target}/{profile}"),
        None => format!("{built_in}/{profile}"),
    };

    for (name, step) in steps {
        say(&format!("\n== {name}"));
        let code = match step {
            Step::Run(f) => f(),
            Step::Cargo(args) => cargo(args),
            Step::Release(target) => release(target, false),
            Step::Names => names::run(&["--report".to_string()]),
            // Each directory holds the programs of one profile; the others are skipped there.
            Step::Budgets => PROGRAMS
                .iter()
                .map(|(profile, _)| profile)
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .map(|profile| budgets::run(&[below(profile)]))
                .fold(0, u8::max),
        };
        if code != 0 {
            warn(&format!("\nfailed: {name}"));
            return code;
        }
    }
    say("\nall checks passed");
    0
}

/// The programs that ship, each with its build profile. Each is built on its own, so that no
/// feature of one reaches another (spike S3), and the node programs with the size profile.
pub(crate) const PROGRAMS: [(&str, &str); 10] = [
    ("release", "sw-cli"),
    ("release", "starwalk-horizon-issuer"),
    ("release", "starwalk-horizon-agent"),
    ("release", "starwalk-horizon-parse"),
    ("release", "starwalk-horizon-web"),
    ("release", "starwalk-horizon-setup"),
    ("release", "swh"),
    ("release-agent", "starwalk-node"),
    ("release-agent", "starwalk-node-priv"),
    ("release-agent", "starwalk-node-lookup"),
];

/// Each program on its own, with `cargo auditable` for a release, which names the crates inside it.
pub(crate) fn release(target: Option<&str>, auditable: bool) -> u8 {
    PROGRAMS
        .iter()
        .map(|(profile, package)| {
            let mut args = vec!["build", "--locked", "--profile", profile, "-p", package];
            if auditable {
                args.insert(0, "auditable");
            }
            if let Some(target) = target {
                args.extend(["--target", target]);
            }
            cargo(&args)
        })
        .fold(0, u8::max)
}

enum Step {
    /// A check of this tool.
    Run(fn() -> u8),
    /// A cargo command.
    Cargo(&'static [&'static str]),
    /// The release build of each program, for a target or for the host.
    Release(Option<&'static str>),
    Names,
    Budgets,
}

/// The target of the release build. The budgets ask for static programs, so on Linux it is the
/// musl target of this machine, as CI's static job builds it (rust-toolchain.toml lists both).
/// Once a program compiles C this needs `musl-gcc`: on Debian, the package `musl-tools`.
/// Elsewhere it is the host.
pub(crate) fn static_target() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-musl"),
        _ => None,
    }
}

/// Runs cargo (the one that started us, when there is one) with the output shown.
pub(crate) fn cargo(args: &[&str]) -> u8 {
    let program = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    match Command::new(program).args(args).status() {
        Ok(status) if status.success() => 0,
        Ok(status) => u8::try_from(status.code().unwrap_or(1)).unwrap_or(1).max(1),
        Err(e) => {
            warn(&format!("cannot run cargo: {e}"));
            127
        }
    }
}
