//! `cargo xtask package [--auditable]`: the release files of C9 3 that this machine can build. On Linux, the
//! release archive and the `sw` archive for its processor, with `get.sh`, `node-install.sh` and `SHA256SUMS`
//! beside them, which is a folder that `get.sh` and `sw node add --release` take. On macOS, the `sw` archive
//! alone. `--auditable` builds with `cargo auditable`, so that each program names its crates, as releases do.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

use crate::ci::{PROGRAMS, cargo, release, static_target};
use crate::out::{say, warn};

/// Where the release files are left.
const OUT: &str = "target/package";

/// What the release archive holds besides its programs: where it is in the repository and where it goes.
/// The programs carry their own copies of the lists and templates. These are for people to read.
const FILES: [(&str, &str); 15] = [
    ("LICENSE", "LICENSE"),
    ("NOTICE", "NOTICE"),
    ("README.md", "README.md"),
    ("SECURITY.md", "SECURITY.md"),
    ("docs/verifying-releases.md", "docs/verifying-releases.md"),
    ("crates/sw-ui/assets/geist/OFL.txt", "licenses/OFL.txt"),
    (
        "crates/sw-ui/assets/icons/CREDITS.txt",
        "licenses/logos.txt",
    ),
    (
        "crates/sw-ui/assets/icons/share-alike/CREDITS.txt",
        "licenses/logos-share-alike.txt",
    ),
    (
        "crates/sw-ui/assets/icons/LUCIDE.txt",
        "licenses/symbols.txt",
    ),
    (
        "crates/sw-password/data/LICENSE-SecLists",
        "licenses/LICENSE-SecLists",
    ),
    (
        "crates/sw-password/data/common-passwords.txt",
        "lists/common-passwords.txt",
    ),
    (
        "crates/starwalk-horizon-issuer/words/eff_large_wordlist.txt",
        "lists/eff_large_wordlist.txt",
    ),
    (
        "packaging/node/templates/app.service",
        "templates/app.service",
    ),
    (
        "packaging/node/templates/app-canary.service",
        "templates/app-canary.service",
    ),
    (
        "packaging/node/templates/container.service",
        "templates/container.service",
    ),
];

/// The folders whose systemd units are shipped, and where they go.
const UNITS: [(&str, &str); 2] = [
    ("packaging/horizon", "units/horizon"),
    ("packaging/node", "units/node"),
];

fn text(e: io::Error) -> String {
    e.to_string()
}

/// The binary that a package builds.
fn binary(package: &str) -> &str {
    if package == "sw-cli" { "sw" } else { package }
}

/// Runs a system program in `dir` and gives its output.
fn output(program: &str, args: &[&str], dir: &Path) -> Result<String, String> {
    let output = Command::new(program)
        .args(args)
        .current_dir(dir)
        // macOS `tar` would add files of its own for extended attributes.
        .env("COPYFILE_DISABLE", "1")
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

/// Copies a file to `to` in an archive's folder, readable by all, and runnable if `run`.
fn put(from: &Path, to: &Path, run: bool) -> Result<(), String> {
    if let Some(folder) = to.parent() {
        fs::create_dir_all(folder).map_err(text)?;
    }
    fs::copy(from, to).map_err(|e| format!("{}: {e}", from.display()))?;
    let mode = if run { 0o755 } else { 0o644 };
    fs::set_permissions(to, fs::Permissions::from_mode(mode)).map_err(text)
}

/// The units of a folder, in order.
fn units(folder: &str) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(folder).map_err(|e| format!("{folder}: {e}"))? {
        let name = entry.map_err(text)?.file_name().into_string();
        let Ok(name) = name else { continue };
        if [".service", ".socket", ".path"]
            .iter()
            .any(|kind| name.ends_with(kind))
        {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// An empty folder `name` in [`OUT`].
fn fresh(name: &str) -> Result<std::path::PathBuf, String> {
    let folder = Path::new(OUT).join(name);
    if folder.exists() {
        fs::remove_dir_all(&folder).map_err(text)?;
    }
    fs::create_dir_all(&folder).map_err(text)?;
    Ok(folder)
}

/// Packs the folder `name` of [`OUT`] into `name.tar.gz`, owned by root.
fn pack(name: &str) -> Result<String, String> {
    let file = format!("{name}.tar.gz");
    let owner: &[&str] = if cfg!(target_os = "macos") {
        &["--no-xattrs", "--uid", "0", "--gid", "0"]
    } else {
        &["--owner=0", "--group=0"]
    };
    let mut args = vec!["-czf", file.as_str()];
    args.extend(owner);
    args.push(name);
    output("tar", &args, Path::new(OUT))?;
    Ok(file)
}

/// The archive of `sw` alone, from the folder where it was built.
fn sw_archive(built: &Path, os: &str, arch: &str) -> Result<String, String> {
    let name = format!("sw-{}-{os}-{arch}", env!("CARGO_PKG_VERSION"));
    let folder = fresh(&name)?;
    put(&built.join("sw"), &folder.join("sw"), true)?;
    for file in ["LICENSE", "NOTICE"] {
        put(Path::new(file), &folder.join(file), false)?;
    }
    pack(&name)
}

/// The Linux release archive, the `sw` archive, the installers and their `SHA256SUMS`.
fn linux(target: &str, arch: &str) -> Result<Vec<String>, String> {
    let name = format!("starwalk-{}-{arch}", env!("CARGO_PKG_VERSION"));
    let folder = fresh(&name)?;
    let built = |profile: &str| Path::new("target").join(target).join(profile);
    for (profile, package) in PROGRAMS {
        let program = binary(package);
        put(
            &built(profile).join(program),
            &folder.join("bin").join(program),
            true,
        )?;
    }
    for (from, to) in FILES {
        put(Path::new(from), &folder.join(to), false)?;
    }
    for (from, to) in UNITS {
        for unit in units(from)? {
            put(
                &Path::new(from).join(&unit),
                &folder.join(to).join(&unit),
                false,
            )?;
        }
    }
    let out = Path::new(OUT);
    let mut files = vec![pack(&name)?];
    files.push(sw_archive(&built("release"), "linux", arch)?);
    for installer in ["packaging/get.sh", "packaging/node/node-install.sh"] {
        let file = installer.rsplit('/').next().unwrap_or(installer);
        put(Path::new(installer), &out.join(file), false)?;
        files.push(file.to_owned());
    }
    let listed: Vec<&str> = files.iter().map(String::as_str).collect();
    let sums = output("sha256sum", &listed, out)?;
    fs::write(out.join("SHA256SUMS"), sums).map_err(text)?;
    files.push("SHA256SUMS".to_owned());
    Ok(files)
}

fn assemble(auditable: bool) -> Result<Vec<String>, String> {
    let arch = std::env::consts::ARCH;
    match std::env::consts::OS {
        "linux" => {
            let Some(target) = static_target() else {
                return Err(format!("there is no release for {arch}"));
            };
            if release(Some(target), auditable) != 0 {
                return Err("the build failed".to_owned());
            }
            linux(target, arch)
        }
        "macos" => {
            let mut args = vec!["build", "--locked", "--release", "-p", "sw-cli"];
            if auditable {
                args.insert(0, "auditable");
            }
            if cargo(&args) != 0 {
                return Err("the build failed".to_owned());
            }
            Ok(vec![sw_archive(
                Path::new("target/release"),
                "macos",
                arch,
            )?])
        }
        other => Err(format!("there is no release for {other}")),
    }
}

pub(crate) fn run(args: &[String]) -> u8 {
    let auditable = match args {
        [] => false,
        [one] if one == "--auditable" => true,
        _ => {
            warn("usage: cargo xtask package [--auditable]");
            return 64;
        }
    };
    match assemble(auditable) {
        Ok(files) => {
            for file in &files {
                say(&format!("{OUT}/{file}"));
            }
            if let Some(release) = files.iter().find(|file| file.starts_with("starwalk-")) {
                say(&format!(
                    "\nFor Horizon: copy {release}, SHA256SUMS and get.sh into one folder on that machine, then\n  \
                       sudo sh get.sh {release}\n\
                     For another server: give sw on your own computer a folder with {release}, SHA256SUMS and\n\
                     node-install.sh:\n  \
                       sw node add you@server --name NAME --release FOLDER"
                ));
            }
            0
        }
        Err(why) => {
            warn(&why);
            1
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::Path;

    use super::{FILES, UNITS, units};

    #[test]
    fn every_file_of_the_release_is_there() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for (from, _) in FILES {
            assert!(root.join(from).is_file(), "{from}");
        }
        for (from, _) in UNITS {
            let folder = root.join(from).display().to_string();
            assert!(!units(&folder).unwrap().is_empty(), "{from}");
        }
    }
}
