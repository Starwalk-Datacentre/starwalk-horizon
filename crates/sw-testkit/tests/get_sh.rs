//! C9 `installer_verify`, `installer_sw` and `installer_whole`: `get.sh` as it is shipped, run by the system's
//! `sh`, with made up `id`, `uname`, `curl`, `cosign`, `sudo`, `install` and `mv` in front of the real tools.
#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FAKE: &str = env!("CARGO_BIN_EXE_sw-fake-tool");
const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/get.sh");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const NAME: &str = concat!("starwalk-", env!("CARGO_PKG_VERSION"), "-x86_64");
const HUB: &str = "https://github.com/Starwalk-Datacentre/starwalk-horizon";

/// What `get.sh` uses besides the made up tools.
const REAL: [&str; 10] = [
    "awk", "basename", "chmod", "cp", "dirname", "gzip", "mktemp", "rm", "sh", "tar",
];

/// What sums a file: Linux has the first, and a Mac may have only the second.
const SUMS: [&str; 2] = ["sha256sum", "shasum"];

struct Stand {
    dir: PathBuf,
}

fn look(tool: &str) -> Option<PathBuf> {
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|folder| Path::new(folder).join(tool))
        .find(|path| path.exists())
}

fn found(tool: &str) -> PathBuf {
    look(tool).unwrap_or_else(|| panic!("{tool} is not on this machine"))
}

fn hex(bytes: &[u8]) -> String {
    sw_sig::sha256(bytes)
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Stand {
    /// A release of `VERSION` on a made up GitHub, and `cosign` or not.
    fn new(name: &str, cosign: bool) -> Stand {
        let dir = std::env::temp_dir().join(format!("sw-get-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        let release = dir.join("release");
        let build = dir.join("build").join(NAME).join("bin");
        for folder in [&bin, &release, &build] {
            std::fs::create_dir_all(folder).unwrap();
        }
        let fakes: &[&str] = if cosign {
            &["id", "uname", "curl", "sudo", "install", "mv", "cosign"]
        } else {
            &["id", "uname", "curl", "sudo", "install", "mv"]
        };
        for fake in fakes {
            symlink(FAKE, bin.join(fake)).unwrap();
        }
        for tool in REAL {
            symlink(found(tool), bin.join(tool)).unwrap();
        }
        for tool in SUMS {
            if let Some(path) = look(tool) {
                symlink(path, bin.join(tool)).unwrap();
            }
        }
        std::fs::copy(FAKE, build.join("swh")).unwrap();
        let archive = release.join(format!("{NAME}.tar.gz"));
        let status = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(dir.join("build"))
            .arg(NAME)
            .status()
            .unwrap();
        assert!(status.success());
        let digest = hex(&std::fs::read(&archive).unwrap());
        std::fs::write(
            release.join("SHA256SUMS"),
            format!("{digest}  {NAME}.tar.gz\n"),
        )
        .unwrap();
        std::fs::write(release.join("SHA256SUMS.sigstore.json"), "a bundle").unwrap();
        Stand { dir }
    }

    /// Adds the archive of `sw` for this system, and lists it.
    fn with_sw(self, system: &str) -> Stand {
        let name = format!("sw-{VERSION}-{system}");
        let folder = self.dir.join("build").join(&name);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::copy(FAKE, folder.join("sw")).unwrap();
        let archive = self.file(&format!("{name}.tar.gz"));
        let status = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(self.dir.join("build"))
            .arg(&name)
            .status()
            .unwrap();
        assert!(status.success());
        let digest = hex(&std::fs::read(&archive).unwrap());
        let mut sums = std::fs::read_to_string(self.file("SHA256SUMS")).unwrap();
        sums.push_str(&format!("{digest}  {name}.tar.gz\n"));
        std::fs::write(self.file("SHA256SUMS"), sums).unwrap();
        self
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join("release").join(name)
    }

    fn run(&self, args: &[&str], with: &[(&str, &str)]) -> Output {
        self.run_script(Path::new(SCRIPT), args, with)
    }

    fn run_script(&self, script: &Path, args: &[&str], with: &[(&str, &str)]) -> Output {
        let mut command = Command::new(found("sh"));
        command
            .arg(script)
            .args(args)
            .env_clear()
            .env("PATH", self.dir.join("bin"))
            .env("TMPDIR", &self.dir)
            .env("SW_FAKE_LOG", self.dir.join("log"))
            .env("SW_FAKE_RELEASE", self.dir.join("release"));
        for (key, value) in with {
            command.env(key, value);
        }
        command.output().unwrap()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }
}

impl Drop for Stand {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn said(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The exit status, and that nothing of the release ran.
fn refused(stand: &Stand, output: &Output, code: i32, words: &str) {
    assert_eq!(output.status.code(), Some(code), "{}", said(output));
    assert!(said(output).contains(words), "{}", said(output));
    assert!(!stand.log().contains("swh "), "{}", stand.log());
}

#[test]
fn installer_verify() {
    let identity = "--certificate-identity https://github.com/Starwalk-Datacentre/starwalk-horizon/.github/workflows/release.yml@refs/tags/v";

    // Downloaded: the release that the script came with, then a named one. swh is told that both checks passed.
    let named = format!("v{VERSION}");
    for (case, args) in [("own", &[][..]), ("named", &[named.as_str()][..])] {
        let stand = Stand::new(case, true);
        let output = stand.run(args, &[]);
        assert!(output.status.success(), "{}", said(&output));
        let log = stand.log();
        assert!(log.contains("cosign verify-blob --bundle"), "{log}");
        let identity = format!(
            "{identity}{VERSION} --certificate-oidc-issuer https://token.actions.githubusercontent.com"
        );
        assert!(log.contains(&identity), "{log}");
        assert!(
            log.contains(&format!(
                "curl {HUB}/releases/download/v{VERSION}/{NAME}.tar.gz"
            )),
            "{log}"
        );
        assert!(
            log.contains("swh install") && log.contains("--checked checksums and signature match"),
            "{log}"
        );
        // It asks nobody which release is the newest.
        assert!(!log.contains("api.github.com"), "{log}");
        // It never downloads in silence or without a limit on time.
        assert!(!log.contains("no limit on time"), "{log}");
        assert!(
            said(&output).contains(&format!("get.sh: downloading {NAME}.tar.gz")),
            "{}",
            said(&output)
        );
    }

    // A cosign that a swapped signature file can fool is not used, and version 2 is told which form to read.
    for (case, version) in [("old3", "v3.1.2"), ("old2", "v2.3.0")] {
        let stand = Stand::new(case, true);
        let output = stand.run(&[VERSION], &[("SW_FAKE_COSIGN", version)]);
        refused(&stand, &output, 1, "cannot be trusted");
        assert!(!stand.log().contains("verify-blob"), "{}", stand.log());
    }
    let stand = Stand::new("two", true);
    let output = stand.run(&[VERSION], &[("SW_FAKE_COSIGN", "v2.5.0")]);
    assert!(output.status.success(), "{}", said(&output));
    assert!(
        stand
            .log()
            .contains("verify-blob --new-bundle-format --bundle"),
        "{}",
        stand.log()
    );

    // A release file on this machine, with its list and signature beside it.
    let stand = Stand::new("local", true);
    let file = stand.file(&format!("{NAME}.tar.gz"));
    let output = stand.run(&[file.to_str().unwrap()], &[("SW_REQUIRE_SIGNATURE", "1")]);
    assert!(output.status.success(), "{}", said(&output));
    assert!(!stand.log().contains("curl"), "{}", stand.log());

    // A damaged file.
    let stand = Stand::new("damaged", true);
    std::fs::write(stand.file(&format!("{NAME}.tar.gz")), "not the release").unwrap();
    let output = stand.run(&[VERSION], &[]);
    refused(&stand, &output, 1, "does not match SHA256SUMS");

    // A wrong signature: cosign's own words are shown, and nothing is installed.
    let stand = Stand::new("signature", true);
    let output = stand.run(&[VERSION], &[("SW_FAKE_SIGNATURE", "bad")]);
    refused(&stand, &output, 1, "does not verify");
    assert!(said(&output).contains("no matching signatures"));

    // No cosign: installed, and swh says that the signature is not checked.
    let stand = Stand::new("none", false);
    let output = stand.run(&[VERSION], &[]);
    assert!(output.status.success(), "{}", said(&output));
    assert!(
        stand.log().contains(
            "--checked checksums match, the signature is not checked: cosign is not installed"
        ),
        "{}",
        stand.log()
    );

    // No cosign, and a signature is required: nothing is installed.
    let stand = Stand::new("required", false);
    let output = stand.run(&[VERSION], &[("SW_REQUIRE_SIGNATURE", "1")]);
    refused(
        &stand,
        &output,
        1,
        "SW_REQUIRE_SIGNATURE=1, and cosign is not installed",
    );

    // A file with no signature beside it, when one is required; and words that are not a version.
    let stand = Stand::new("unsigned", true);
    std::fs::remove_file(stand.file("SHA256SUMS.sigstore.json")).unwrap();
    let file = stand.file(&format!("{NAME}.tar.gz"));
    let output = stand.run(&[file.to_str().unwrap()], &[("SW_REQUIRE_SIGNATURE", "1")]);
    refused(&stand, &output, 1, "there is no signature beside it");
    for wrong in ["0.1.0/../..", "latest", "1.0"] {
        let output = stand.run(&[wrong], &[]);
        refused(&stand, &output, 64, "is not a version");
    }
}

/// Another version than the script's own is asked for by its name, and a Mac is no place for Horizon.
#[test]
fn installer_other() {
    let stand = Stand::new("other", true);
    let output = stand.run(&["9.9.9"], &[]);
    refused(&stand, &output, 1, "of release v9.9.9");
    assert!(
        stand.log().contains("/v9.9.9/SHA256SUMS"),
        "{}",
        stand.log()
    );
    let output = stand.run(&[], &[("SW_FAKE_SYSTEM", "Darwin arm64")]);
    refused(&stand, &output, 2, "sh get.sh sw");
    let output = stand.run(&[], &[("SW_FAKE_UID", "501")]);
    refused(&stand, &output, 2, "run it with sudo");
    let output = stand.run(&[], &[("SW_FAKE_SYSTEM", "FreeBSD amd64")]);
    refused(&stand, &output, 2, "is not supported");
}

/// `get.sh sw` (C9 4.1): one file, root's, on every system there is an archive for, with the same checks.
#[test]
fn installer_sw() {
    for (case, kernel, system) in [
        ("linux", "Linux x86_64", "linux-x86_64"),
        ("linux-arm", "Linux aarch64", "linux-aarch64"),
        ("mac", "Darwin arm64", "macos-aarch64"),
        ("mac-intel", "Darwin x86_64", "macos-x86_64"),
    ] {
        for uid in ["0", "501"] {
            let stand = Stand::new(&format!("sw-{case}-{uid}"), true).with_sw(system);
            let with = [("SW_FAKE_SYSTEM", kernel), ("SW_FAKE_UID", uid)];
            let output = stand.run(&["sw"], &with);
            assert!(output.status.success(), "{}", said(&output));
            let log = stand.log();
            assert!(
                log.contains(&format!("/v{VERSION}/sw-{VERSION}-{system}.tar.gz")),
                "{log}"
            );
            assert!(log.contains("cosign verify-blob"), "{log}");
            // Root's file, beside the old one and then over it, and sudo for that alone.
            let sudo = if uid == "0" { "" } else { "sudo " };
            let steps: Vec<&str> = log
                .lines()
                .filter(|l| {
                    ["sudo ", "install ", "mv "]
                        .iter()
                        .any(|t| l.starts_with(t))
                })
                .filter(|l| !l.contains("install -d "))
                .collect();
            assert_eq!(steps.len(), 2, "{log}");
            assert!(
                steps[0].starts_with(&format!("{sudo}install -o 0 -g 0 -m 0755 "))
                    && steps[0].ends_with("/sw /usr/local/bin/.sw.new"),
                "{log}"
            );
            assert_eq!(
                steps[1],
                format!("{sudo}mv -f /usr/local/bin/.sw.new /usr/local/bin/sw")
            );
            assert_eq!(said(&output).contains("for sudo"), uid != "0");
            let shown = String::from_utf8_lossy(&output.stdout).into_owned();
            assert!(
                shown.contains(&format!("sw {VERSION} is installed")),
                "{shown}"
            );
            assert!(shown.contains("sw login --horizon"), "{shown}");
            // It never runs what it installs, and never Horizon's own tool.
            assert!(!log.contains("swh "), "{log}");
        }
    }

    // Refused, with nothing put in place: a damaged archive, a wrong signature, no such version.
    let untouched = |stand: &Stand, output: &Output, code: i32, words: &str| {
        refused(stand, output, code, words);
        assert!(!stand.log().contains("/usr/local/bin"), "{}", stand.log());
    };
    let archive = format!("sw-{VERSION}-linux-x86_64.tar.gz");
    let stand = Stand::new("sw-damaged", true).with_sw("linux-x86_64");
    std::fs::write(stand.file(&archive), "not sw").unwrap();
    untouched(
        &stand,
        &stand.run(&["sw"], &[]),
        1,
        "does not match SHA256SUMS",
    );
    let stand = Stand::new("sw-signature", true).with_sw("linux-x86_64");
    let output = stand.run(&["sw"], &[("SW_FAKE_SIGNATURE", "bad")]);
    untouched(&stand, &output, 1, "does not verify");
    let stand = Stand::new("sw-required", false).with_sw("linux-x86_64");
    let output = stand.run(&["sw"], &[("SW_REQUIRE_SIGNATURE", "1")]);
    untouched(&stand, &output, 1, "cosign is not installed");
    let stand = Stand::new("sw-version", true).with_sw("linux-x86_64");
    untouched(
        &stand,
        &stand.run(&["sw", "9.9.9"], &[]),
        1,
        "of release v9.9.9",
    );
    untouched(
        &stand,
        &stand.run(&["sw", "../x"], &[]),
        64,
        "is not a version",
    );
    untouched(&stand, &stand.run(&["sw", VERSION, "x"], &[]), 64, "usage");
}

/// People pipe the script into a shell, so a script that arrives in part must do nothing (C9 5): cut after every
/// line, and at every byte of the last one.
#[test]
fn installer_whole() {
    let stand = Stand::new("whole", true).with_sw("linux-x86_64");
    let whole = std::fs::read_to_string(SCRIPT).unwrap();
    let last = whole.trim_end().rfind('\n').unwrap() + 1;
    let mut cuts: Vec<usize> = whole[..last]
        .match_indices('\n')
        .map(|(at, _)| at + 1)
        .collect();
    cuts.extend(last..whole.trim_end().len() - 1);
    let part = stand.dir.join("part.sh");
    for at in cuts {
        std::fs::write(&part, &whole[..at]).unwrap();
        for args in [&[][..], &["sw"][..]] {
            stand.run_script(&part, args, &[]);
            assert_eq!(stand.log(), "", "cut at byte {at}");
        }
    }
    std::fs::write(&part, whole.trim_end()).unwrap();
    assert!(stand.run_script(&part, &["sw"], &[]).status.success());
    assert!(stand.log().contains("/usr/local/bin/sw"));
}
