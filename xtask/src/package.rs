//! `cargo xtask package`: the release file of C9 3 for this Linux machine, built here, with its SHA256SUMS and
//! `get.sh` beside it. The signed release of a tag comes with step 1.6.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::ci::{PROGRAMS, release, static_target};
use crate::out::{say, warn};

/// Where the release file is left.
const OUT: &str = "target/package";

fn fail(why: &str) -> u8 {
    warn(why);
    1
}

/// The binary that a package builds.
fn binary(package: &str) -> &str {
    if package == "sw-cli" { "sw" } else { package }
}

/// Runs a system program and gives its output.
fn run_output(program: &str, args: &[&str], dir: &Path) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(dir)
        .output()
        .map_err(|e| format!("{program}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "{program}: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn assemble(target: &str, arch: &str) -> Result<(), String> {
    let version = env!("CARGO_PKG_VERSION");
    let name = format!("starwalk-{version}-{arch}");
    let out = Path::new(OUT);
    let folder = out.join(&name);
    let bin = folder.join("bin");
    let io = |e: std::io::Error| e.to_string();
    if folder.exists() {
        fs::remove_dir_all(&folder).map_err(io)?;
    }
    fs::create_dir_all(&bin).map_err(io)?;
    for (profile, package) in PROGRAMS {
        let from = Path::new("target")
            .join(target)
            .join(profile)
            .join(binary(package));
        fs::copy(&from, bin.join(binary(package)))
            .map_err(|e| format!("{}: {e}", from.display()))?;
    }
    let file = format!("{name}.tar.gz");
    run_output(
        "tar",
        &["-czf", &file, "--owner=0", "--group=0", &name],
        out,
    )?;
    let sums = run_output("sha256sum", &[&file], out)?;
    fs::write(out.join("SHA256SUMS"), sums).map_err(io)?;
    fs::copy("packaging/get.sh", out.join("get.sh")).map_err(io)?;
    say(&format!("{OUT}/{file}\n{OUT}/SHA256SUMS\n{OUT}/get.sh"));
    say(&format!(
        "\nOn the machine: copy the three files into one folder, then\n  sudo sh get.sh {file}"
    ));
    Ok(())
}

pub(crate) fn run() -> u8 {
    let Some(target) = static_target() else {
        return fail(
            "cargo xtask package runs on Linux, x86_64 or aarch64: the installer is for Linux",
        );
    };
    let arch = target.split('-').next().unwrap_or("x86_64");
    if release(Some(target)) != 0 {
        return fail("the build failed");
    }
    match assemble(target, arch) {
        Ok(()) => 0,
        Err(why) => fail(&why),
    }
}
