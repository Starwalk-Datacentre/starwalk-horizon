//! The release files that `sw node add` and `sw node update` send to a server (C9 3 and 4): the archive of the server's processor,
//! `node-install.sh` and `SHA256SUMS`, out of the folder given with `--release` or downloaded from the release
//! of `sw`'s own version. Each file is checked against `SHA256SUMS` here, and again by root on the server. The
//! list's signature is checked with `cosign` where it is installed.

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sw_release::{MOST_ARCHIVE, MOST_INSTALLER, Refusal, SUMS, Signature, Tools};

use crate::Fail;

pub use sw_release::INSTALLER;

/// The files of one release for one processor, checked.
pub struct Release {
    /// `starwalk-<version>-<arch>`, the folder at the top of the archive.
    pub name: String,
    pub archive: Vec<u8>,
    pub archive_digest: [u8; 32],
    pub installer: Vec<u8>,
    pub installer_digest: [u8; 32],
}

impl std::fmt::Debug for Release {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)
    }
}

fn refused(why: Refusal) -> Fail {
    Fail::Refused(why.0)
}

/// Whether the folder holds a release list with the installer in it and, where it has a signature, whether that
/// holds. Before anything is sent anywhere: the archive is looked for when the server's processor is known.
///
/// # Errors
/// [`Fail::Refused`].
pub fn check(folder: &Path, tools: &dyn Tools) -> Result<Signature, Fail> {
    let list = sw_release::list(folder).map_err(refused)?;
    if !list.iter().any(|(name, _)| name == INSTALLER) {
        return Err(Fail::Refused(format!(
            "{} does not list {INSTALLER}. Use a release folder.",
            folder.join(SUMS).display()
        )));
    }
    sw_release::signature(folder, named(&list, folder)?, tools).map_err(refused)
}

/// The version of a release folder.
///
/// # Errors
/// [`Fail::Refused`] for a folder whose list names no release, or several.
pub fn version(folder: &Path) -> Result<String, Fail> {
    let list = sw_release::list(folder).map_err(refused)?;
    named(&list, folder).map(str::to_owned)
}

fn named<'a>(list: &'a sw_release::List, folder: &Path) -> Result<&'a str, Fail> {
    sw_release::version_of(list).ok_or_else(|| {
        Fail::Refused(format!(
            "{} lists no release of one version.",
            folder.join(SUMS).display()
        ))
    })
}

/// The release of the folder for one processor, `x86_64` or `aarch64`.
///
/// # Errors
/// [`Fail::Refused`] for a folder with no release for it, more than one, or a file that does not match.
pub fn load(folder: &Path, arch: &str) -> Result<Release, Fail> {
    let list = sw_release::list(folder).map_err(refused)?;
    let mut archives = list
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| sw_release::archive(name).is_some_and(|(_, of)| of == arch));
    let (Some(file), None) = (archives.next(), archives.next()) else {
        return Err(Fail::Refused(format!(
            "{} must list one release for {arch}.",
            folder.join(SUMS).display()
        )));
    };
    let (archive, archive_digest) =
        sw_release::listed(folder, &list, file, MOST_ARCHIVE).map_err(refused)?;
    let (installer, installer_digest) =
        sw_release::listed(folder, &list, INSTALLER, MOST_INSTALLER).map_err(refused)?;
    let name = file.strip_suffix(".tar.gz").unwrap_or(file).to_owned();
    Ok(Release {
        name,
        archive,
        archive_digest,
        installer,
        installer_digest,
    })
}

/// A folder of this run alone, removed when it is dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Scratch, Fail> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        let path = std::env::temp_dir().join(format!("sw-release-{}-{nanos}", std::process::id()));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|why| Fail::Failed(format!("{}: {why}", path.display())))?;
        Ok(Scratch(path))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // What stays behind is a public release in a folder only this person reads.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The release of `version` for one processor, downloaded into a folder of its own and checked.
///
/// # Errors
/// [`Fail::Refused`] when there is no such release, or a file or the signature does not match.
pub fn download(
    version: &str,
    arch: &str,
    tools: &dyn Tools,
) -> Result<(Release, Signature), Fail> {
    let scratch = Scratch::new()?;
    let signature = sw_release::download(&scratch.0, version, arch, tools).map_err(|why| {
        Fail::Refused(format!(
            "{why} Or give the release files with --release FOLDER."
        ))
    })?;
    Ok((load(&scratch.0, arch)?, signature))
}

/// What `sw` says of a release whose files match its list.
#[must_use]
pub fn checked(name: &str, signature: Signature) -> String {
    match signature {
        Signature::Verified => {
            format!("{name} matches SHA256SUMS, and cosign says its signature is this project's.")
        }
        Signature::NoCosign => format!(
            "{name} matches SHA256SUMS. Its signature is not checked: cosign is not installed."
        ),
        Signature::Absent => {
            format!("{name} matches SHA256SUMS. The folder holds no signature, so none is checked.")
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::{Path, PathBuf};

    use sw_release::{Refusal, Signature, Tools, url};
    use sw_sig::sha256;

    use super::{check, download, load};
    use crate::Fail;

    /// Files as GitHub would serve them, and a `cosign` that is missing, or finds every signature good or bad.
    #[derive(Default)]
    struct Served {
        files: Vec<(String, Vec<u8>)>,
        cosign: Option<bool>,
    }

    impl Tools for Served {
        fn fetch(&self, url: &str, into: &Path, _: u64) -> Result<(), Refusal> {
            let (_, bytes) = self
                .files
                .iter()
                .find(|(at, _)| at == url)
                .ok_or_else(|| Refusal(format!("{url} could not be downloaded: 404")))?;
            std::fs::write(into, bytes).unwrap();
            Ok(())
        }

        fn cosign_present(&self) -> bool {
            self.cosign.is_some()
        }

        fn cosign_verify(&self, _: &Path, _: &str, _: &Path) -> Result<bool, Refusal> {
            Ok(self.cosign == Some(true))
        }
    }

    fn hex(bytes: &[u8]) -> String {
        sha256(bytes)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn folder(name: &str, sums: &str, files: &[(&str, &[u8])]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sw-release-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for (file, bytes) in files {
            std::fs::write(dir.join(file), bytes).unwrap();
        }
        std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
        dir
    }

    fn refused(result: Result<impl std::fmt::Debug, Fail>, words: &str) {
        match result {
            Err(Fail::Refused(why)) => assert!(why.contains(words), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_release_is_taken_only_as_its_list_says() {
        let offline = Served::default();
        let archive: &[u8] = b"the archive";
        let installer: &[u8] = b"the installer";
        let name = "starwalk-0.1.0-aarch64.tar.gz";
        let sums = format!(
            "{}  {name}\n{}  node-install.sh\n{}  starwalk-0.1.0-x86_64.tar.gz\n",
            hex(archive),
            hex(installer),
            hex(b"another")
        );
        let files = [(name, archive), ("node-install.sh", installer)];
        let dir = folder("good", &sums, &files);
        assert_eq!(check(&dir, &offline), Ok(Signature::Absent));
        let release = load(&dir, "aarch64").unwrap();
        assert_eq!(release.name, "starwalk-0.1.0-aarch64");
        assert_eq!(release.archive, archive);
        assert_eq!(release.installer, installer);
        // Listed, but not there.
        assert!(load(&dir, "x86_64").is_err());
        refused(load(&dir, "riscv64"), "one release for riscv64");
        // A signature that is not the release's stops everything.
        std::fs::write(dir.join("SHA256SUMS.sigstore.json"), b"a bundle").unwrap();
        let wrong = Served {
            cosign: Some(false),
            ..Served::default()
        };
        refused(check(&dir, &wrong), "is not that of release v0.1.0");
        // A file that was changed after the list was made.
        std::fs::write(dir.join(name), b"another archive").unwrap();
        refused(load(&dir, "aarch64"), "does not match");
        // No installer in the list, two releases for one processor, a list that is not one, and none.
        let alone = folder("alone", &format!("{}  {name}\n", hex(archive)), &files);
        refused(check(&alone, &offline), "does not list node-install.sh");
        let two = format!("{sums}{}  starwalk-0.2.0-aarch64.tar.gz\n", hex(archive));
        let two = folder("two", &two, &files);
        refused(load(&two, "aarch64"), "one release");
        refused(check(&two, &offline), "one version");
        refused(
            check(&folder("bad", "not a list\n", &files), &offline),
            "not a list of SHA-256",
        );
        let none = std::env::temp_dir().join("sw-release-none");
        assert!(check(&none, &offline).is_err());
        for dir in ["good", "alone", "two", "bad"] {
            let _ = std::fs::remove_dir_all(
                std::env::temp_dir().join(format!("sw-release-{}-{dir}", std::process::id())),
            );
        }
    }

    #[test]
    fn a_downloaded_release_is_checked_like_a_folder() {
        let archive: &[u8] = b"the archive";
        let installer: &[u8] = b"the installer";
        let name = "starwalk-0.1.0-x86_64.tar.gz";
        let sums = format!(
            "{}  {name}\n{}  node-install.sh\n",
            hex(archive),
            hex(installer)
        );
        let served = |archive: &[u8]| Served {
            files: vec![
                (url("0.1.0", "SHA256SUMS"), sums.as_bytes().to_vec()),
                (url("0.1.0", name), archive.to_vec()),
                (url("0.1.0", "node-install.sh"), installer.to_vec()),
            ],
            cosign: None,
        };
        let (release, signature) = download("0.1.0", "x86_64", &served(archive)).unwrap();
        assert_eq!(release.archive, archive);
        assert_eq!(signature, Signature::NoCosign);
        refused(
            download("0.1.0", "x86_64", &served(b"changed")),
            "does not match",
        );
        refused(
            download("0.0.9", "x86_64", &served(archive)),
            "--release FOLDER",
        );
    }
}
