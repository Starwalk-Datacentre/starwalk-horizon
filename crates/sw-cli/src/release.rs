//! The release files that `sw node add` sends to a server (C9 3 and 4), out of the folder given with `--release`:
//! the archive of the server's processor, `node-install.sh` and `SHA256SUMS`. Each file is checked against
//! `SHA256SUMS` here, and again by root on the server. The signature of a release is checked from step 1.6.

use std::fs::File;
use std::io::Read as _;
use std::path::Path;

use sw_sig::sha256;

use crate::Fail;

/// The list of digests.
const SUMS: &str = "SHA256SUMS";
/// The node installer, one of the two installer stubs.
pub const INSTALLER: &str = "node-install.sh";
const MOST_SUMS: u64 = 64 * 1024;
const MOST_INSTALLER: u64 = 64 * 1024;
const MOST_ARCHIVE: u64 = 256 * 1024 * 1024;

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

/// Reads a file of the folder, whole and within `most` bytes. A link to a file is followed: a release folder is
/// the person's own, and what is in it is checked against its digest.
fn read(folder: &Path, name: &str, most: u64) -> Result<Vec<u8>, Fail> {
    let path = folder.join(name);
    let wrong = |why: &dyn std::fmt::Display| Fail::Refused(format!("{}: {why}", path.display()));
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

/// The names and digests of `SHA256SUMS`, as `sha256sum` writes them.
fn sums(folder: &Path) -> Result<Vec<(String, [u8; 32])>, Fail> {
    let bytes = read(folder, SUMS, MOST_SUMS)?;
    let wrong = || {
        Fail::Refused(format!(
            "{} is not a list of SHA-256 digests.",
            folder.join(SUMS).display()
        ))
    };
    let text = String::from_utf8(bytes).map_err(|_| wrong())?;
    text.lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (hex, rest) = line.split_once(' ').ok_or_else(wrong)?;
            let name = rest.strip_prefix([' ', '*']).ok_or_else(wrong)?;
            Ok((name.to_owned(), digest(hex).ok_or_else(wrong)?))
        })
        .collect()
}

/// Whether the folder holds a release list with the installer in it, before anything is sent anywhere. The
/// archive is looked for when the server's processor is known.
///
/// # Errors
/// [`Fail::Refused`].
pub fn check(folder: &Path) -> Result<(), Fail> {
    if sums(folder)?.iter().any(|(name, _)| name == INSTALLER) {
        Ok(())
    } else {
        Err(Fail::Refused(format!(
            "{} does not list {INSTALLER}. Use a folder that cargo xtask package made.",
            folder.join(SUMS).display()
        )))
    }
}

/// A file that `SHA256SUMS` lists, checked against it.
fn listed(
    folder: &Path,
    list: &[(String, [u8; 32])],
    name: &str,
    most: u64,
) -> Result<(Vec<u8>, [u8; 32]), Fail> {
    let (_, wanted) = list
        .iter()
        .find(|(listed, _)| listed == name)
        .ok_or_else(|| Fail::Refused(format!("SHA256SUMS does not list {name}.")))?;
    let bytes = read(folder, name, most)?;
    if sha256(&bytes).map_err(|_| Fail::Failed("No hash.".to_owned()))? != *wanted {
        return Err(Fail::Refused(format!(
            "{name} does not match SHA256SUMS. Nothing was sent."
        )));
    }
    Ok((bytes, *wanted))
}

/// The release of the folder for one processor, `x86_64` or `aarch64`.
///
/// # Errors
/// [`Fail::Refused`] for a folder with no release for it, more than one, or a file that does not match.
pub fn load(folder: &Path, arch: &str) -> Result<Release, Fail> {
    let list = sums(folder)?;
    let ending = format!("-{arch}.tar.gz");
    let plain = |name: &str| {
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
    };
    let mut archives = list
        .iter()
        .map(|(name, _)| name)
        .filter(|name| name.starts_with("starwalk-") && name.ends_with(&ending) && plain(name));
    let (Some(file), None) = (archives.next(), archives.next()) else {
        return Err(Fail::Refused(format!(
            "{} must list one release for {arch}.",
            folder.join(SUMS).display()
        )));
    };
    let (archive, archive_digest) = listed(folder, &list, file, MOST_ARCHIVE)?;
    let (installer, installer_digest) = listed(folder, &list, INSTALLER, MOST_INSTALLER)?;
    let name = file.strip_suffix(".tar.gz").unwrap_or(file).to_owned();
    Ok(Release {
        name,
        archive,
        archive_digest,
        installer,
        installer_digest,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::path::PathBuf;

    use sw_sig::sha256;

    use super::{check, load};
    use crate::Fail;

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
        check(&dir).unwrap();
        let release = load(&dir, "aarch64").unwrap();
        assert_eq!(release.name, "starwalk-0.1.0-aarch64");
        assert_eq!(release.archive, archive);
        assert_eq!(release.installer, installer);
        // Listed, but not there.
        assert!(load(&dir, "x86_64").is_err());
        refused(load(&dir, "riscv64"), "one release for riscv64");
        // A file that was changed after the list was made.
        std::fs::write(dir.join(name), b"another archive").unwrap();
        refused(load(&dir, "aarch64"), "does not match");
        // No installer in the list, two releases for one processor, a list that is not one, and none.
        let alone = folder("alone", &format!("{}  {name}\n", hex(archive)), &files);
        refused(check(&alone), "does not list node-install.sh");
        let two = format!("{sums}{}  starwalk-0.2.0-aarch64.tar.gz\n", hex(archive));
        refused(load(&folder("two", &two, &files), "aarch64"), "one release");
        refused(
            check(&folder("bad", "not a list\n", &files)),
            "not a list of SHA-256",
        );
        let none = std::env::temp_dir().join("sw-release-none");
        assert!(check(&none).is_err());
        for dir in ["good", "alone", "two", "bad"] {
            let _ = std::fs::remove_dir_all(
                std::env::temp_dir().join(format!("sw-release-{}-{dir}", std::process::id())),
            );
        }
    }
}
