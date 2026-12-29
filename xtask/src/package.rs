//! `cargo xtask package [--auditable] [--sw] [--window FILE]`: the release files of C9 3 that this machine can
//! build. On Linux, the release archive and the `sw` archive for its processor, with `get.sh`, `node-install.sh`
//! and `SHA256SUMS` beside them, which is a folder that `get.sh` and `sw node add --release` take. On macOS, the
//! `sw` archive alone. `--auditable` builds with `cargo auditable`, so that each program names its crates, as
//! releases do.
//!
//! The `sw` archive holds StarWalk's window too (C9 4.1). On Linux a release builds it in Debian 12 and gives it with
//! `--window`. Without that it is built here, and runs on systems as new as this one. `--sw` makes that archive alone.

use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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

/// What tells a system that StarWalk's window opens `starwalk:` links.
const DESKTOP: &str = "packaging/window/starwalk.desktop";
const PLIST: &str = "packaging/window/Info.plist";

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
fn fresh(name: &str) -> Result<PathBuf, String> {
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

/// The version as a Mac takes it, three numbers. A pre release has the numbers of its release.
fn numbers(version: &str) -> &str {
    version.split(['-', '+']).next().unwrap_or(version)
}

/// Builds StarWalk's window on this machine, for this machine.
fn window(auditable: bool) -> Result<PathBuf, String> {
    let into = Path::new("target/window");
    let path = into.display().to_string();
    let mut args = vec!["build", "--locked", "--release", "--manifest-path"];
    args.extend(["window/Cargo.toml", "--target-dir", &path]);
    if auditable {
        args.insert(0, "auditable");
    }
    if cargo(&args) != 0 {
        return Err("StarWalk's window was not built. On Linux it needs the package libwebkit2gtk-4.1-dev, or give one that is built: --window FILE".to_owned());
    }
    Ok(into.join("release/starwalk-window"))
}

/// Puts the window into the folder of an archive: for a Mac an app, and else the program and what tells a desktop of it.
fn put_window(window: &Path, folder: &Path, os: &str) -> Result<(), String> {
    if os == "macos" {
        let app = folder.join("StarWalk.app/Contents");
        put(window, &app.join("MacOS/starwalk-window"), true)?;
        put(Path::new(PLIST), &app.join("Info.plist"), false)?;
        let list = fs::read_to_string(PLIST).map_err(|e| format!("{PLIST}: {e}"))?;
        let list = list.replace("@VERSION@", numbers(env!("CARGO_PKG_VERSION")));
        return fs::write(app.join("Info.plist"), list).map_err(text);
    }
    put(window, &folder.join("starwalk-window"), true)?;
    put(Path::new(DESKTOP), &folder.join("starwalk.desktop"), false)
}

/// The archive of `sw` and the window, from the folder where `sw` was built.
fn sw_archive(built: &Path, window: &Path, os: &str, arch: &str) -> Result<String, String> {
    let name = format!("sw-{}-{os}-{arch}", env!("CARGO_PKG_VERSION"));
    let folder = fresh(&name)?;
    put(&built.join("sw"), &folder.join("sw"), true)?;
    put_window(window, &folder, os)?;
    for file in ["LICENSE", "NOTICE"] {
        put(Path::new(file), &folder.join(file), false)?;
    }
    pack(&name)
}

/// The Linux release archive, the `sw` archive, the installers and their `SHA256SUMS`.
fn linux(target: &str, arch: &str, window: &Path) -> Result<Vec<String>, String> {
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
    files.push(sw_archive(&built("release"), window, "linux", arch)?);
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

/// Builds `sw`, for this target or for this machine.
fn sw(auditable: bool, target: Option<&str>) -> Result<(), String> {
    let mut args = vec!["build", "--locked", "--release", "-p", "sw-cli"];
    if auditable {
        args.insert(0, "auditable");
    }
    args.extend(target.iter().flat_map(|target| ["--target", *target]));
    if cargo(&args) != 0 {
        return Err("the build failed".to_owned());
    }
    Ok(())
}

fn assemble(auditable: bool, only_sw: bool, given: Option<PathBuf>) -> Result<Vec<String>, String> {
    let arch = std::env::consts::ARCH;
    let made = || match given {
        Some(window) if window.is_file() => Ok(window),
        Some(window) => Err(format!("{} is not there", window.display())),
        None => window(auditable),
    };
    match std::env::consts::OS {
        "linux" => {
            let Some(target) = static_target() else {
                return Err(format!("there is no release for {arch}"));
            };
            let window = made()?;
            if only_sw {
                sw(auditable, Some(target))?;
                let built = Path::new("target").join(target).join("release");
                return Ok(vec![sw_archive(&built, &window, "linux", arch)?]);
            }
            if release(Some(target), auditable) != 0 {
                return Err("the build failed".to_owned());
            }
            linux(target, arch, &window)
        }
        "macos" => {
            let window = made()?;
            sw(auditable, None)?;
            Ok(vec![sw_archive(
                Path::new("target/release"),
                &window,
                "macos",
                arch,
            )?])
        }
        other => Err(format!("there is no release for {other}")),
    }
}

pub(crate) fn run(args: &[String]) -> u8 {
    let (mut auditable, mut only_sw, mut window) = (false, false, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match (arg.as_str(), args.as_slice()) {
            ("--auditable", _) => auditable = true,
            ("--sw", _) => only_sw = true,
            ("--window", [file, ..]) => {
                window = Some(PathBuf::from(file));
                args.next();
            }
            _ => {
                warn("usage: cargo xtask package [--auditable] [--sw] [--window FILE]");
                return 64;
            }
        }
    }
    match assemble(auditable, only_sw, window) {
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

    use super::{DESKTOP, FILES, PLIST, UNITS, numbers, units};

    /// C9 4.1: both name the link and the program where `get.sh` puts it, and the window has the version of `sw`.
    #[test]
    fn a_system_is_told_of_the_window() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let read = |file: &str| std::fs::read_to_string(root.join(file)).unwrap();
        let desktop = read(DESKTOP);
        for line in [
            "Exec=/usr/local/lib/starwalk/starwalk-window %u",
            "MimeType=x-scheme-handler/starwalk;",
            "NoDisplay=true",
        ] {
            assert!(desktop.lines().any(|one| one == line), "{line}");
        }
        let list = read(PLIST);
        for part in [
            "<string>starwalk</string>",
            "<string>starwalk-window</string>",
        ] {
            assert!(list.contains(part), "{part}");
        }
        assert_eq!(list.matches("@VERSION@").count(), 2);
        assert_eq!(
            (numbers("0.2.0-alpha.1"), numbers("0.1.2")),
            ("0.2.0", "0.1.2")
        );
        let version = concat!("\nversion = \"", env!("CARGO_PKG_VERSION"), "\"\n");
        for file in ["window/Cargo.toml", "window/Cargo.lock"] {
            let text = read(file);
            let (_, after) = text.split_once("name = \"starwalk-window\"").unwrap();
            assert!(after.starts_with(version), "{file}");
        }
    }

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
