//! C9 `installer_verify`: `get.sh` as it is shipped, run by the system's `sh`, with made up `id`, `uname`,
//! `curl` and `cosign` in front of the real tools.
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
const VERSION: &str = "0.1.0";
const NAME: &str = "starwalk-0.1.0-x86_64";

/// What `get.sh` uses besides the made up tools.
const REAL: [&str; 12] = [
    "awk",
    "basename",
    "cp",
    "dirname",
    "gzip",
    "head",
    "mktemp",
    "rm",
    "sed",
    "sh",
    "sha256sum",
    "tar",
];

struct Stand {
    dir: PathBuf,
}

fn found(tool: &str) -> PathBuf {
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|folder| Path::new(folder).join(tool))
        .find(|path| path.exists())
        .unwrap_or_else(|| panic!("{tool} is not on this machine"))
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
            &["id", "uname", "curl", "cosign"]
        } else {
            &["id", "uname", "curl"]
        };
        for fake in fakes {
            symlink(FAKE, bin.join(fake)).unwrap();
        }
        for tool in REAL {
            symlink(found(tool), bin.join(tool)).unwrap();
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
        std::fs::write(
            release.join("latest.json"),
            format!("{{\n  \"tag_name\": \"v{VERSION}\",\n  \"name\": \"v{VERSION}\"\n}}\n"),
        )
        .unwrap();
        Stand { dir }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.dir.join("release").join(name)
    }

    fn run(&self, args: &[&str], with: &[(&str, &str)]) -> Output {
        let mut command = Command::new(found("sh"));
        command
            .arg(SCRIPT)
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
    let identity = "--certificate-identity https://github.com/Starwalk-Datacentre/starwalk-horizon/.github/workflows/release.yml@refs/tags/v0.1.0 --certificate-oidc-issuer https://token.actions.githubusercontent.com";

    // Downloaded: the newest release, then a named one. swh is told that both checks passed.
    for (case, args) in [("newest", &[][..]), ("named", &["v0.1.0"][..])] {
        let stand = Stand::new(case, true);
        let output = stand.run(args, &[]);
        assert!(output.status.success(), "{}", said(&output));
        let log = stand.log();
        assert!(log.contains("cosign verify-blob --bundle"), "{log}");
        assert!(log.contains(identity), "{log}");
        assert!(
            log.contains(
                "curl https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/download/v0.1.0/starwalk-0.1.0-x86_64.tar.gz"
            ),
            "{log}"
        );
        assert!(
            log.contains("swh install") && log.contains("--checked checksums and signature match"),
            "{log}"
        );
        assert_eq!(log.contains("api.github.com"), args.is_empty(), "{log}");
        // It never downloads in silence or without a limit on time.
        assert!(!log.contains("no limit on time"), "{log}");
        assert!(
            said(&output).contains("get.sh: downloading starwalk-0.1.0-x86_64.tar.gz"),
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
