//! A release of StarWalk Horizon and how it is checked (contract C9 3 and 4). `sw` uses it to put the software
//! on a server, and so does `swh upgrade`. `get.sh` makes the same checks in shell.
//!
//! The checksums catch a damaged download. The signature, checked with `cosign` where it is installed, is what
//! proves that the files came from this project's release workflow, at the tag of that version.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;
use std::process::{Command, Output};

mod version;

pub use version::Version;

/// The GitHub repository whose releases are downloaded.
pub const REPOSITORY: &str = "Starwalk-Datacentre/starwalk-horizon";
/// Who vouches for the identity that signed a release.
pub const ISSUER: &str = "https://token.actions.githubusercontent.com";
/// The list of digests.
pub const SUMS: &str = "SHA256SUMS";
/// The signature of the list.
pub const SIGNATURE: &str = "SHA256SUMS.sigstore.json";
/// The node installer, one of the two installer stubs.
pub const INSTALLER: &str = "node-install.sh";
/// The processors that there is a release for.
pub const PROCESSORS: [&str; 2] = ["x86_64", "aarch64"];

const MOST_SUMS: u64 = 64 * 1024;
const MOST_SIGNATURE: u64 = 1024 * 1024;
/// No release archive is larger.
pub const MOST_ARCHIVE: u64 = 256 * 1024 * 1024;
/// No installer stub is larger.
pub const MOST_INSTALLER: u64 = 64 * 1024;

/// The names of a list and their SHA-256.
pub type List = Vec<(String, [u8; 32])>;

/// Why a release was not taken, in words for the person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal(pub String);

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refusal {}

/// Whether the signature of a release's list was checked. A signature that fails is a [`Refusal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signature {
    /// `cosign` says that it is this project's release of that version.
    Verified,
    /// `cosign` is not installed here.
    NoCosign,
    /// The folder holds no signature.
    Absent,
}

/// The system tools that a release is fetched and checked with.
pub trait Tools {
    /// Downloads `url` into the file `into`, at most `most` bytes.
    ///
    /// # Errors
    /// [`Refusal`] when the file cannot be had.
    fn fetch(&self, url: &str, into: &Path, most: u64) -> Result<(), Refusal>;

    /// Whether `cosign` is installed.
    fn cosign_present(&self) -> bool;

    /// Whether `bundle` is the signature of `file` by `identity`.
    ///
    /// # Errors
    /// [`Refusal`] when `cosign` cannot be run.
    fn cosign_verify(&self, bundle: &Path, identity: &str, file: &Path) -> Result<bool, Refusal>;
}

/// `curl` and `cosign` of the person's path.
#[derive(Clone, Copy, Debug, Default)]
pub struct Installed;

/// What a tool said last, with no control characters.
fn said(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr)
        .lines()
        .rfind(|line| !line.trim().is_empty())
        .unwrap_or("no reason given")
        .chars()
        .filter(|c| !c.is_control())
        .take(300)
        .collect()
}

impl Tools for Installed {
    fn fetch(&self, url: &str, into: &Path, most: u64) -> Result<(), Refusal> {
        let output = Command::new("curl")
            .args(["--fail", "--silent", "--show-error", "--location"])
            .args(["--proto", "=https", "--proto-redir", "=https", "--tlsv1.2"])
            .args(["--connect-timeout", "20", "--max-time", "900"])
            .args(["--max-filesize", &most.to_string(), "--output"])
            .arg(into)
            .arg(url)
            .output()
            .map_err(|why| Refusal(format!("curl did not start: {why}")))?;
        if output.status.success() {
            return Ok(());
        }
        Err(Refusal(format!(
            "{url} could not be downloaded: {}",
            said(&output)
        )))
    }

    fn cosign_present(&self) -> bool {
        Command::new("cosign")
            .arg("version")
            .output()
            .is_ok_and(|output| output.status.success())
    }

    fn cosign_verify(&self, bundle: &Path, identity: &str, file: &Path) -> Result<bool, Refusal> {
        let started = |why: std::io::Error| Refusal(format!("cosign did not start: {why}"));
        let printed = Command::new("cosign")
            .arg("version")
            .output()
            .map_err(started)?;
        let printed = String::from_utf8_lossy(&printed.stdout);
        let mut command = Command::new("cosign");
        command.arg("verify-blob");
        match cosign_of(git_version(&printed)) {
            Cosign::AsItIs => {}
            Cosign::Told => {
                command.arg("--new-bundle-format");
            }
            Cosign::Refused => {
                return Err(Refusal(
                    "This cosign cannot be trusted with the check: update it to 3.1.3 or later, or remove it."
                        .to_owned(),
                ));
            }
        }
        command
            .arg("--bundle")
            .arg(bundle)
            .args(["--certificate-identity", identity])
            .args(["--certificate-oidc-issuer", ISSUER])
            .arg(file)
            .output()
            .map(|output| output.status.success())
            .map_err(started)
    }
}

/// How a `cosign` of some version is run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cosign {
    AsItIs,
    /// Version 2 is told to read only a Sigstore bundle.
    Told,
    /// It cannot be trusted with this check.
    Refused,
}

/// The `GitVersion` of what `cosign version` prints.
fn git_version(printed: &str) -> &str {
    printed
        .lines()
        .find_map(|line| line.strip_prefix("GitVersion:"))
        .map_or("", str::trim)
}

/// Before 2.4 `cosign` cannot read the signature of a release, and from 3.0.0 to 3.1.2 a swapped signature
/// file can fool it (GHSA-fx35-mq7g-6g98). Version 2 can be fooled in the same way unless it is told which
/// form to read. `get.sh` holds the same rule. A version that does not say what it is runs as it is.
fn cosign_of(version: &str) -> Cosign {
    let mut parts = version
        .strip_prefix('v')
        .unwrap_or_default()
        .splitn(3, '.')
        .map(|part| {
            part.split(['-', '+'])
                .next()
                .and_then(|n| n.parse::<u32>().ok())
        });
    let mut next = || parts.next().flatten();
    match (next(), next(), next()) {
        (Some(0 | 1), ..)
        | (Some(2), Some(0..=3), _)
        | (Some(3), Some(0), _)
        | (Some(3), Some(1), Some(0..=2)) => Cosign::Refused,
        (Some(2), ..) => Cosign::Told,
        _ => Cosign::AsItIs,
    }
}

/// The identity that signs the release of `version` (C9 3).
#[must_use]
pub fn identity(version: &str) -> String {
    format!("https://github.com/{REPOSITORY}/.github/workflows/release.yml@refs/tags/v{version}")
}

/// Where a file of the release of `version` is.
#[must_use]
pub fn url(version: &str, file: &str) -> String {
    format!("https://github.com/{REPOSITORY}/releases/download/v{version}/{file}")
}

/// The version of the newest release, as its list of checksums names it. GitHub's newest is never a candidate.
/// The list is fetched into `folder`. Nothing is trusted on it: the version it names is checked when it is
/// downloaded, and an older one than what is installed is refused.
///
/// # Errors
/// [`Refusal`] when there is none, or its list names no one version.
pub fn latest(folder: &Path, tools: &dyn Tools) -> Result<String, Refusal> {
    let from = format!("https://github.com/{REPOSITORY}/releases/latest/download/{SUMS}");
    tools.fetch(&from, &folder.join(SUMS), MOST_SUMS)?;
    version_of(&list(folder)?)
        .map(str::to_owned)
        .ok_or_else(|| Refusal("The newest release names no version.".to_owned()))
}

/// Whether this is `<major>.<minor>.<patch>`, with `-<pre release>` of letters, digits, `.` and `-` or
/// without.
#[must_use]
pub fn is_version(version: &str) -> bool {
    let (release, pre) = match version.split_once('-') {
        Some((release, pre)) => (release, Some(pre)),
        None => (version, None),
    };
    let numbers: Vec<&str> = release.split('.').collect();
    numbers.len() == 3
        && numbers
            .iter()
            .all(|n| !n.is_empty() && n.len() <= 9 && n.bytes().all(|b| b.is_ascii_digit()))
        && pre.is_none_or(|pre| {
            !pre.is_empty()
                && pre.len() <= 32
                && pre
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
}

/// The version and the processor of a release archive's name, `starwalk-<version>-<arch>.tar.gz`.
#[must_use]
pub fn archive(name: &str) -> Option<(&str, &str)> {
    let stem = name.strip_prefix("starwalk-")?.strip_suffix(".tar.gz")?;
    PROCESSORS.into_iter().find_map(|processor| {
        let version = stem.strip_suffix(processor)?.strip_suffix('-')?;
        is_version(version).then_some((version, processor))
    })
}

fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
}

fn digest(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (slot, pair) in out.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// The names and digests of a `SHA256SUMS`, as `sha256sum` writes them. `None` for anything else, a name that
/// is not a plain file name, or a name that is there twice.
#[must_use]
pub fn sums(bytes: &[u8]) -> Option<List> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut list = List::new();
    for line in text.split('\n').filter(|line| !line.is_empty()) {
        let (hex, rest) = line.split_once(' ')?;
        let name = rest.strip_prefix([' ', '*'])?;
        if !plain(name) || list.iter().any(|(listed, _)| listed == name) {
            return None;
        }
        list.push((name.to_owned(), digest(hex)?));
    }
    Some(list)
}

/// The version of the release archives that a list names, when it names at least one and all are of one.
#[must_use]
pub fn version_of(list: &List) -> Option<&str> {
    let mut versions = list
        .iter()
        .filter_map(|(name, _)| archive(name))
        .map(|(version, _)| version);
    let first = versions.next()?;
    versions.all(|other| other == first).then_some(first)
}

/// A file of a release folder, whole and within `most` bytes. A link is followed: the folder is the person's
/// own, and what is in it is checked against its digest.
///
/// # Errors
/// [`Refusal`] for a file that cannot be read, is not a file or is too large.
pub fn read(folder: &Path, name: &str, most: u64) -> Result<Vec<u8>, Refusal> {
    let path = folder.join(name);
    let wrong = |why: &dyn std::fmt::Display| Refusal(format!("{}: {why}", path.display()));
    let file = File::open(&path).map_err(|why| wrong(&why))?;
    if !file.metadata().map_err(|why| wrong(&why))?.is_file() {
        return Err(wrong(&"not a file"));
    }
    let mut bytes = Vec::new();
    file.take(most.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|why| wrong(&why))?;
    if bytes.len() as u64 > most {
        return Err(wrong(&"larger than a release file can be"));
    }
    Ok(bytes)
}

/// The list of a release folder.
///
/// # Errors
/// [`Refusal`] when there is none, or it is not one.
pub fn list(folder: &Path) -> Result<List, Refusal> {
    sums(&read(folder, SUMS, MOST_SUMS)?).ok_or_else(|| {
        Refusal(format!(
            "{} is not a list of SHA-256 digests.",
            folder.join(SUMS).display()
        ))
    })
}

/// A file that the folder's list names, checked against it.
///
/// # Errors
/// [`Refusal`] for a name that the list has not, or a file that does not match.
pub fn listed(
    folder: &Path,
    list: &List,
    name: &str,
    most: u64,
) -> Result<(Vec<u8>, [u8; 32]), Refusal> {
    let (_, wanted) = list
        .iter()
        .find(|(listed, _)| listed == name)
        .ok_or_else(|| Refusal(format!("SHA256SUMS does not list {name}.")))?;
    let bytes = read(folder, name, most)?;
    let found = sw_sig::sha256(&bytes).map_err(|_| Refusal("No hash.".to_owned()))?;
    if found != *wanted {
        return Err(Refusal(format!(
            "{name} does not match SHA256SUMS. Nothing was taken from it."
        )));
    }
    Ok((bytes, *wanted))
}

/// Checks the signature of the folder's list against the release workflow's identity for `version`.
///
/// # Errors
/// [`Refusal`] for a signature that is not that identity's signature of this list.
pub fn signature(folder: &Path, version: &str, tools: &dyn Tools) -> Result<Signature, Refusal> {
    let bundle = folder.join(SIGNATURE);
    if !bundle.is_file() {
        return Ok(Signature::Absent);
    }
    if !tools.cosign_present() {
        return Ok(Signature::NoCosign);
    }
    if !tools.cosign_verify(&bundle, &identity(version), &folder.join(SUMS))? {
        return Err(Refusal(format!(
            "The signature of SHA256SUMS is not that of release v{version} of this project. Nothing was taken from it."
        )));
    }
    Ok(Signature::Verified)
}

/// Downloads what `sw` needs of the release of `version` for one processor into `folder`: the list and its
/// signature first, so that a signature that fails stops before the rest. The files are checked against the
/// list by whoever reads them.
///
/// # Errors
/// [`Refusal`].
pub fn download(
    folder: &Path,
    version: &str,
    processor: &str,
    tools: &dyn Tools,
) -> Result<Signature, Refusal> {
    if !is_version(version) || !PROCESSORS.contains(&processor) {
        return Err(Refusal(format!(
            "There is no release v{version} for {processor}."
        )));
    }
    tools.fetch(&url(version, SUMS), &folder.join(SUMS), MOST_SUMS)?;
    let signed = if tools.cosign_present() {
        tools.fetch(
            &url(version, SIGNATURE),
            &folder.join(SIGNATURE),
            MOST_SIGNATURE,
        )?;
        signature(folder, version, tools)?
    } else {
        Signature::NoCosign
    };
    let list = list(folder)?;
    let archive = format!("starwalk-{version}-{processor}.tar.gz");
    for (name, most) in [
        (archive.as_str(), MOST_ARCHIVE),
        (INSTALLER, MOST_INSTALLER),
    ] {
        if !list.iter().any(|(listed, _)| listed == name) {
            return Err(Refusal(format!("Release v{version} lists no {name}.")));
        }
        tools.fetch(&url(version, name), &folder.join(name), most)?;
    }
    Ok(signed)
}

/// What the fuzz target calls.
pub mod fuzz {
    use std::fmt::Write as _;

    use super::sums;

    /// `sums_parse`: a list that is read is written back and reads the same.
    ///
    /// # Errors
    /// The invariant that did not hold.
    pub fn sums_parse(data: &[u8]) -> Result<(), &'static str> {
        let Some(list) = sums(data) else {
            return Ok(());
        };
        let mut text = String::new();
        for (name, digest) in &list {
            for byte in digest {
                write!(text, "{byte:02x}").map_err(|_| "a string that cannot be written")?;
            }
            writeln!(text, "  {name}").map_err(|_| "a string that cannot be written")?;
        }
        if sums(text.as_bytes()).as_ref() != Some(&list) {
            return Err("a written list reads differently");
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    use super::*;

    const VERSION: &str = "0.1.0";

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sw-rel-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn line(name: &str, bytes: &[u8]) -> String {
        let digest: String = sw_sig::sha256(bytes)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("{digest}  {name}\n")
    }

    /// A release on a made up GitHub, and a `cosign` that knows one good signature.
    struct Stand {
        cosign: bool,
        good: bool,
        files: Vec<(String, Vec<u8>)>,
        asked: RefCell<Vec<String>>,
    }

    impl Stand {
        fn new() -> Stand {
            let archive = "starwalk-0.1.0-aarch64.tar.gz";
            let sums = line(archive, b"an archive") + &line(INSTALLER, b"an installer");
            Stand {
                cosign: true,
                good: true,
                files: vec![
                    (url(VERSION, SUMS), sums.into_bytes()),
                    (url(VERSION, SIGNATURE), b"a bundle".to_vec()),
                    (url(VERSION, archive), b"an archive".to_vec()),
                    (url(VERSION, INSTALLER), b"an installer".to_vec()),
                ],
                asked: RefCell::new(Vec::new()),
            }
        }
    }

    impl Tools for Stand {
        fn fetch(&self, url: &str, into: &Path, most: u64) -> Result<(), Refusal> {
            self.asked.borrow_mut().push(url.to_owned());
            let (_, bytes) = self
                .files
                .iter()
                .find(|(at, _)| at == url)
                .ok_or_else(|| Refusal(format!("{url} could not be downloaded: 404")))?;
            assert!(bytes.len() as u64 <= most);
            std::fs::write(into, bytes).unwrap();
            Ok(())
        }

        fn cosign_present(&self) -> bool {
            self.cosign
        }

        fn cosign_verify(
            &self,
            bundle: &Path,
            identity: &str,
            file: &Path,
        ) -> Result<bool, Refusal> {
            assert_eq!(
                identity,
                "https://github.com/Starwalk-Datacentre/starwalk-horizon/.github/workflows/release.yml@refs/tags/v0.1.0"
            );
            assert!(bundle.ends_with(SIGNATURE) && file.ends_with(SUMS));
            Ok(self.good)
        }
    }

    #[test]
    fn a_download_takes_the_signature_first_and_stops_when_it_fails() {
        let into = folder("good");
        let stand = Stand::new();
        assert_eq!(
            download(&into, VERSION, "aarch64", &stand),
            Ok(Signature::Verified)
        );
        let list = list(&into).unwrap();
        assert_eq!(version_of(&list), Some(VERSION));
        assert!(listed(&into, &list, INSTALLER, MOST_INSTALLER).is_ok());

        let mut wrong = Stand::new();
        wrong.good = false;
        let why = download(&folder("wrong"), VERSION, "aarch64", &wrong).unwrap_err();
        assert!(why.0.contains("is not that of release v0.1.0"), "{why}");
        assert_eq!(wrong.asked.borrow().len(), 2, "nothing else was fetched");

        let mut none = Stand::new();
        none.cosign = false;
        assert_eq!(
            download(&folder("none"), VERSION, "aarch64", &none),
            Ok(Signature::NoCosign)
        );

        for (version, processor, words) in [
            (VERSION, "x86_64", "lists no starwalk-0.1.0-x86_64.tar.gz"),
            ("0.2.0", "aarch64", "404"),
            ("0.1.0/../..", "aarch64", "There is no release"),
        ] {
            let why = download(&folder("other"), version, processor, &Stand::new()).unwrap_err();
            assert!(why.0.contains(words), "{why}");
        }
    }

    #[test]
    fn the_newest_release_is_named_by_its_list() {
        let mut stand = Stand::new();
        assert!(latest(&folder("no-latest"), &stand).is_err());
        let sums = stand.files[0].1.clone();
        stand.files.push((
            "https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/latest/download/SHA256SUMS"
                .to_owned(),
            sums,
        ));
        assert_eq!(latest(&folder("latest"), &stand), Ok(VERSION.to_owned()));
    }

    #[test]
    fn a_cosign_that_can_be_fooled_is_not_run() {
        let printed = "  a banner\nGitVersion:    v3.1.6\nGitCommit:     abc\n";
        assert_eq!(git_version(printed), "v3.1.6");
        for (version, how) in [
            ("v1.13.1", Cosign::Refused),
            ("v2.3.0", Cosign::Refused),
            ("v2.4.0", Cosign::Told),
            ("v2.6.6", Cosign::Told),
            ("v2.10.0", Cosign::Told),
            ("v3.0.6", Cosign::Refused),
            ("v3.1.2", Cosign::Refused),
            ("v3.1.2-dirty", Cosign::Refused),
            ("v3.1.3", Cosign::AsItIs),
            ("v3.1.10", Cosign::AsItIs),
            ("v4.0.0", Cosign::AsItIs),
            ("devel", Cosign::AsItIs),
        ] {
            assert_eq!(cosign_of(version), how, "{version}");
        }
    }

    #[test]
    fn a_damaged_file_does_not_match() {
        let into = folder("damaged");
        std::fs::write(into.join(SUMS), line("a.tar.gz", b"one")).unwrap();
        std::fs::write(into.join("a.tar.gz"), b"two").unwrap();
        let why = listed(&into, &list(&into).unwrap(), "a.tar.gz", 64).unwrap_err();
        assert!(why.0.contains("does not match"), "{why}");
        assert!(listed(&into, &List::new(), "a.tar.gz", 64).is_err());
        assert!(read(&into, "a.tar.gz", 2).is_err());
    }

    #[test]
    fn a_list_is_read_only_as_sha256sum_writes_it() {
        let good = line("starwalk-0.1.0-aarch64.tar.gz", b"x");
        assert_eq!(sums(good.as_bytes()).unwrap().len(), 1);
        let digest = good.split(' ').next().unwrap();
        for bad in [
            format!("{digest} name\n"),
            format!("{digest}  ../name\n"),
            format!("{digest}  a b\n"),
            format!("{digest}  name\r\n"),
            format!("{digest}  name\n{digest}  name\n"),
            "abc  name\n".to_owned(),
        ] {
            assert_eq!(sums(bad.as_bytes()), None, "{bad:?}");
        }
    }

    #[test]
    fn versions_and_archive_names() {
        for good in ["0.1.0", "10.2.3-rc.1", "0.1.0-alpha-2"] {
            assert!(is_version(good), "{good}");
        }
        for bad in [
            "1.0",
            "1.0.0.0",
            "v1.0.0",
            "1.0.x",
            "1.0.0-",
            "1.0.0-a b",
            "1.0.0+x",
        ] {
            assert!(!is_version(bad), "{bad}");
        }
        assert_eq!(
            archive("starwalk-0.1.0-rc.1-x86_64.tar.gz"),
            Some(("0.1.0-rc.1", "x86_64"))
        );
        assert_eq!(archive("starwalk-0.1.0-arm.tar.gz"), None);
        let two = sums(
            (line("starwalk-0.1.0-aarch64.tar.gz", b"a")
                + &line("starwalk-0.2.0-x86_64.tar.gz", b"b"))
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(version_of(&two), None);
    }
}
