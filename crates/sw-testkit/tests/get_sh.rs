//! C9 `installer_verify`, `installer_sw`, `installer_window` and `installer_whole`: `get.sh` as it is shipped, run by the
//! system's `sh`, with made up `id`, `uname`, `curl`, `cosign`, `sudo`, `install`, `mv` and others in front of the real
//! tools. One test installs for real. It runs only when it is asked for, on a machine that is there for that.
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
const REAL: [&str; 9] = [
    "awk", "basename", "chmod", "cp", "dirname", "gzip", "mktemp", "sh", "tar",
];

/// The made up ones that every stand has.
const FAKES: [&str; 9] = [
    "id",
    "uname",
    "curl",
    "sudo",
    "install",
    "mv",
    "rm",
    "ldconfig",
    "update-desktop-database",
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
        for fake in FAKES.iter().chain(cosign.then_some(&"cosign")) {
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
        self.with_files(system, &["sw"])
    }

    /// The same as a release has it, with StarWalk's window.
    fn with_window(self, system: &str) -> Stand {
        let files: &[&str] = if system.starts_with("macos") {
            &[
                "sw",
                "StarWalk.app/Contents/Info.plist",
                "StarWalk.app/Contents/MacOS/starwalk-window",
            ]
        } else {
            &["sw", "starwalk-window", "starwalk.desktop"]
        };
        self.with_files(system, files)
    }

    fn with_files(self, system: &str, files: &[&str]) -> Stand {
        let name = format!("sw-{VERSION}-{system}");
        let folder = self.dir.join("build").join(&name);
        for file in files {
            let file = folder.join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::copy(FAKE, file).unwrap();
        }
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

/// What was put in place and as what: `MODE TARGET` for each file that was moved to where it stays, in order. Every one
/// belongs to root, and none is written over while it runs.
fn placed(log: &str, sudo: &str) -> Vec<String> {
    let mut made = std::collections::BTreeMap::new();
    let mut all = Vec::new();
    for line in log.lines() {
        let Some(line) = line.strip_prefix(sudo) else {
            continue;
        };
        let words: Vec<&str> = line.split(' ').collect();
        match words.as_slice() {
            ["install", "-o", "0", "-g", "0", "-m", mode, _, to] => {
                made.insert((*to).to_owned(), (*mode).to_owned());
            }
            ["mv", "-f", from, to] => match made.remove(*from) {
                Some(mode) => all.push(format!("{mode} {to}")),
                None => all.push(format!("folder {to}")),
            },
            _ => {}
        }
    }
    // The files of an app come with its folder.
    all.extend(made.into_iter().map(|(to, mode)| format!("{mode} {to}")));
    all
}

/// C9 4.1: StarWalk's window comes with `sw`, on a Mac and on a Linux with a desktop. Without one `sw` comes alone, and
/// a line says so.
#[test]
fn installer_window() {
    const PROGRAM: &str = "0755 /usr/local/lib/starwalk/starwalk-window";
    const LINKS: &str = "0644 /usr/local/share/applications/starwalk.desktop";
    const SW: &str = "0755 /usr/local/bin/sw";
    type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], bool, &'a str);
    let session = ("XDG_CURRENT_DESKTOP", "GNOME");
    let webkit = ("SW_FAKE_WEBKIT", "yes");
    let cases: [Case<'_>; 5] = [
        (
            "both",
            &[session, webkit],
            true,
            "It opens when you press a button",
        ),
        (
            "library",
            &[webkit],
            true,
            "It opens when you press a button",
        ),
        (
            "wayland",
            &[("WAYLAND_DISPLAY", "wayland-0")],
            true,
            "needs one more package",
        ),
        ("x11", &[("DISPLAY", ":0")], true, "install WebKitGTK 4.1"),
        ("none", &[], false, "This computer has no desktop"),
    ];
    for (case, with, comes, words) in cases {
        for uid in ["0", "501"] {
            let stand =
                Stand::new(&format!("window-{case}-{uid}"), true).with_window("linux-x86_64");
            let mut with = with.to_vec();
            with.push(("SW_FAKE_UID", uid));
            let output = stand.run(&["sw"], &with);
            assert!(output.status.success(), "{}", said(&output));
            let shown = String::from_utf8_lossy(&output.stdout).into_owned();
            assert!(shown.contains(words), "{case}: {shown}");
            assert!(
                shown.contains(&format!("sw {VERSION} is installed")),
                "{shown}"
            );
            let log = stand.log();
            let sudo = if uid == "0" { "" } else { "sudo " };
            let wanted: &[&str] = if comes { &[PROGRAM, LINKS, SW] } else { &[SW] };
            assert_eq!(placed(&log, sudo), wanted, "{log}");
            assert_eq!(
                log.contains(&format!(
                    "{sudo}update-desktop-database -q /usr/local/share/applications"
                )),
                comes
            );
        }
    }
    // The command of the system that is there.
    let stand = Stand::new("window-apt", true).with_window("linux-x86_64");
    symlink(FAKE, stand.dir.join("bin/apt-get")).unwrap();
    let shown = stand.run(&["sw"], &[session]).stdout;
    let shown = String::from_utf8_lossy(&shown).into_owned();
    assert!(
        shown.contains("sudo apt install libwebkit2gtk-4.1-0"),
        "{shown}"
    );
    // It installs no package of the system by itself.
    assert!(!stand.log().contains("webkit"), "{}", stand.log());

    // A Mac: the app is made beside the old one, in a folder of root's, and then takes its place.
    for uid in ["0", "501"] {
        let stand = Stand::new(&format!("window-mac-{uid}"), true).with_window("macos-aarch64");
        let with = [("SW_FAKE_SYSTEM", "Darwin arm64"), ("SW_FAKE_UID", uid)];
        let output = stand.run(&["sw"], &with);
        assert!(output.status.success(), "{}", said(&output));
        let shown = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(
            shown.contains("StarWalk's window is installed too."),
            "{shown}"
        );
        let log = stand.log();
        let sudo = if uid == "0" { "" } else { "sudo " };
        let new = "/Library/StarWalk/.new/StarWalk.app/Contents";
        assert_eq!(
            placed(&log, sudo),
            [
                "folder /Library/StarWalk/StarWalk.app".to_owned(),
                SW.to_owned(),
                format!("0644 {new}/Info.plist"),
                format!("0755 {new}/MacOS/starwalk-window"),
            ],
            "{log}"
        );
        for folder in ["/Library/StarWalk", new, &format!("{new}/MacOS")] {
            let line = format!("{sudo}install -d -o 0 -g 0 -m 0755 {folder}");
            assert!(log.lines().any(|one| one == line), "{line}\n{log}");
        }
        assert!(!log.contains("/Applications"), "{log}");
    }

    // A damaged archive puts no window in place either.
    let stand = Stand::new("window-damaged", true).with_window("linux-x86_64");
    std::fs::write(
        stand.file(&format!("sw-{VERSION}-linux-x86_64.tar.gz")),
        "x",
    )
    .unwrap();
    let output = stand.run(&["sw"], &[session, webkit]);
    refused(&stand, &output, 1, "does not match SHA256SUMS");
    assert!(!stand.log().contains("/usr/local"), "{}", stand.log());
}

/// The same with nothing made up but the download: the archive in `SW_REAL_ARCHIVE` is installed on this machine, twice,
/// and stays. `SW_REAL_WINDOW=no` is a machine without a desktop. CI runs it on machines that it throws away.
#[test]
#[ignore = "installs sw and StarWalk's window on this machine"]
fn installer_window_for_real() {
    use std::os::unix::fs::MetadataExt as _;
    let archive = PathBuf::from(std::env::var_os("SW_REAL_ARCHIVE").expect("SW_REAL_ARCHIVE"));
    let comes = std::env::var_os("SW_REAL_WINDOW").is_none_or(|value| value != "no");
    let stand = Stand::new("real", false);
    let name = archive.file_name().unwrap().to_str().unwrap();
    std::fs::copy(&archive, stand.file(name)).unwrap();
    let digest = hex(&std::fs::read(&archive).unwrap());
    std::fs::write(stand.file("SHA256SUMS"), format!("{digest}  {name}\n")).unwrap();
    let own = stand.dir.join("curl");
    std::fs::create_dir_all(&own).unwrap();
    symlink(FAKE, own.join("curl")).unwrap();
    let path = std::env::var("PATH").unwrap();
    for _ in 0..2 {
        let output = Command::new("sh")
            .arg(SCRIPT)
            .arg("sw")
            .env("PATH", format!("{}:{path}", own.display()))
            .env("SW_FAKE_RELEASE", stand.dir.join("release"))
            .output()
            .unwrap();
        let shown = String::from_utf8_lossy(&output.stdout).into_owned();
        assert!(output.status.success(), "{}\n{shown}", said(&output));
        assert_eq!(
            shown.contains("StarWalk's window is installed too."),
            comes,
            "{shown}"
        );
    }
    let window: &[(&str, u32)] = if cfg!(target_os = "macos") {
        &[
            ("/Library/StarWalk", 0o755),
            ("/Library/StarWalk/StarWalk.app", 0o755),
            ("/Library/StarWalk/StarWalk.app/Contents", 0o755),
            ("/Library/StarWalk/StarWalk.app/Contents/Info.plist", 0o644),
            ("/Library/StarWalk/StarWalk.app/Contents/MacOS", 0o755),
            (
                "/Library/StarWalk/StarWalk.app/Contents/MacOS/starwalk-window",
                0o755,
            ),
        ]
    } else {
        &[
            ("/usr/local/lib/starwalk", 0o755),
            ("/usr/local/lib/starwalk/starwalk-window", 0o755),
            ("/usr/local/share/applications/starwalk.desktop", 0o644),
        ]
    };
    for (file, mode) in window.iter().chain(&[("/usr/local/bin/sw", 0o755)]) {
        if !comes && *file != "/usr/local/bin/sw" {
            assert!(!Path::new(file).exists(), "{file}");
            continue;
        }
        let about = std::fs::metadata(file).unwrap_or_else(|why| panic!("{file}: {why}"));
        let got = (about.uid(), about.gid(), about.mode() & 0o7777);
        assert_eq!(got, (0, 0, *mode), "{file}");
    }
    let version = Command::new("/usr/local/bin/sw")
        .arg("version")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        format!("sw {VERSION}\n")
    );
    if cfg!(target_os = "macos") {
        opens_the_link();
    }
}

/// A Mac starts the app when somebody opens a link of Horizon's.
fn opens_the_link() {
    let link = "starwalk:horizon.example.com/4c7n0w3z6r9t2y5b8d1f4h7k0m";
    assert!(Command::new("open").arg(link).status().unwrap().success());
    let app = "/Library/StarWalk/StarWalk.app/Contents/MacOS/starwalk-window";
    let runs = || {
        let found = Command::new("pgrep").args(["-f", app]).status().unwrap();
        found.success()
    };
    let until = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !runs() {
        assert!(std::time::Instant::now() < until, "the link opened nothing");
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    let _ = Command::new("pkill").args(["-f", app]).status();
}

/// People pipe the script into a shell, so a script that arrives in part must do nothing (C9 5): cut after every
/// line, and at every byte of the last one.
#[test]
fn installer_whole() {
    let stand = Stand::new("whole", true).with_window("linux-x86_64");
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
