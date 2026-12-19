//! What CI runs, run locally: `cargo xtask ci [--fast]`. This replaces tests/ci.sh. It stops at the
//! first failure. `--fast` skips `cargo audit` (it fetches the advisory database) and the release
//! build.

use crate::out::{say, warn};
use crate::{budgets, deps, docs_style, names, secrets};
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
        ("the second reader stays independent", Step::Run(deps::run)),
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
        steps.push(("release build of sw", Step::Release(target)));
        steps.push(("budgets", Step::Budgets));
    }

    let built_in = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".to_string());
    let release_dir = match target {
        Some(target) => format!("{built_in}/{target}/release"),
        None => format!("{built_in}/release"),
    };

    for (name, step) in steps {
        say(&format!("\n== {name}"));
        let code = match step {
            Step::Run(f) => f(),
            Step::Cargo(args) => cargo(args),
            Step::Release(target) => {
                let mut args = vec!["build", "--locked", "--release", "-p", "sw-cli"];
                if let Some(target) = target {
                    args.extend(["--target", target]);
                }
                cargo(&args)
            }
            Step::Names => names::run(&["--report".to_string()]),
            Step::Budgets => budgets::run(std::slice::from_ref(&release_dir)),
        };
        if code != 0 {
            warn(&format!("\nfailed: {name}"));
            return code;
        }
    }
    say("\nall checks passed");
    0
}

enum Step {
    /// A check of this tool.
    Run(fn() -> u8),
    /// A cargo command.
    Cargo(&'static [&'static str]),
    /// The release build of `sw`, for a target or for the host.
    Release(Option<&'static str>),
    Names,
    Budgets,
}

/// The target of the release build. The budgets ask for static programs, so on Linux it is the
/// musl target of this machine, as CI's static job builds it (rust-toolchain.toml lists both).
/// Once a program compiles C this needs `musl-gcc`: on Debian, the package `musl-tools`.
/// Elsewhere it is the host.
fn static_target() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Some("x86_64-unknown-linux-musl"),
        ("linux", "aarch64") => Some("aarch64-unknown-linux-musl"),
        _ => None,
    }
}

/// Runs cargo (the one that started us, when there is one) with the output shown.
fn cargo(args: &[&str]) -> u8 {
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
