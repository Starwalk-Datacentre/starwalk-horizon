//! `ssh-keygen`, which signs for `sw` (C8 3 and 9.3). `sw` holds no key and speaks no protocol to the
//! security key: OpenSSH does, so no code of ours touches the key.

use std::fs::{self, DirBuilder, File};
use std::io::Read as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sw_sig::Namespace;
use sw_text::PublicKey;

use crate::Fail;
use crate::tty::Tty;

/// Homebrew's OpenSSH, on a Mac with Apple silicon and on one with an Intel chip, which are the two places
/// that have security key support (Apple's own `ssh-keygen` has none).
const HOMEBREW: [&str; 2] = [
    "/opt/homebrew/opt/openssh/bin/ssh-keygen",
    "/usr/local/opt/openssh/bin/ssh-keygen",
];
/// Apple's, which cannot use a security key.
const APPLE: &str = "/usr/bin/ssh-keygen";

/// What the person is told when no `ssh-keygen` can use a security key.
pub const INSTALL: &str = "sw needs OpenSSH 8.2 or later that can use a security key. Apple's own ssh-keygen cannot. Run: brew install openssh";

/// The `ssh-keygen` that signs, by C8 9.3: Homebrew's by its path (Apple silicon, then Intel), then the first
/// `ssh-keygen` on the path. On a Mac, Apple's is never taken.
///
/// `exists` says whether a file is there, and `path` is the folders of `$PATH`, so that the order can be tested
/// with no machine.
///
/// # Errors
/// [`Fail::Refused`] with the command that installs the right one on a Mac, and a plain line elsewhere.
pub fn find(mac: bool, exists: &dyn Fn(&Path) -> bool, path: &[PathBuf]) -> Result<PathBuf, Fail> {
    if mac {
        for place in HOMEBREW {
            if exists(Path::new(place)) {
                return Ok(PathBuf::from(place));
            }
        }
    }
    for folder in path {
        let candidate = folder.join("ssh-keygen");
        if exists(&candidate) && !(mac && candidate == Path::new(APPLE)) {
            return Ok(candidate);
        }
    }
    Err(Fail::Refused(if mac {
        INSTALL.to_owned()
    } else {
        "sw needs ssh-keygen, from OpenSSH 8.2 or later. Install the OpenSSH client with your system's package manager.".to_owned()
    }))
}

/// `ssh-keygen` as this machine has it.
///
/// # Errors
/// [`Fail::Refused`] as for [`find`].
pub fn locate() -> Result<PathBuf, Fail> {
    let folders: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|value| std::env::split_paths(&value).collect())
        .unwrap_or_default();
    find(
        cfg!(target_os = "macos"),
        &|file: &Path| file.is_file(),
        &folders,
    )
}

/// The most bytes of a public key file.
const MOST_PUBLIC: u64 = 16 * 1024;

/// The public key of a signing key's file: the `.pub` file beside it, the file itself when it is one, or else
/// what `ssh-keygen -y` reads out of it, which may ask for the file's passphrase.
///
/// # Errors
/// [`Fail::Refused`] for a file that holds no key that StarWalk takes.
pub fn public_key(keygen: &Path, key: &str) -> Result<PublicKey, Fail> {
    let file = match (key.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(key),
    };
    let beside = if key.ends_with(".pub") {
        file.clone()
    } else {
        let mut name = file.clone().into_os_string();
        name.push(".pub");
        PathBuf::from(name)
    };
    let mut text = String::new();
    let read =
        File::open(&beside).and_then(|found| found.take(MOST_PUBLIC).read_to_string(&mut text));
    if read.is_err() {
        let out = Command::new(keygen)
            .args(["-y", "-f"])
            .arg(&file)
            .stderr(Stdio::inherit())
            .output()
            .map_err(|why| Fail::Failed(format!("Cannot run {}: {why}", keygen.display())))?;
        if !out.status.success() {
            return Err(Fail::Refused(format!(
                "Cannot read the public key of {key}. What ssh-keygen said is above."
            )));
        }
        text = String::from_utf8_lossy(&out.stdout).into_owned();
    }
    let mut words = text.split_ascii_whitespace();
    words
        .next()
        .zip(words.next())
        .and_then(|(kind, blob)| PublicKey::parse(&format!("{kind} {blob}")).ok())
        .ok_or_else(|| {
            Fail::Refused(format!(
                "{key} holds no key that StarWalk takes. It takes ed25519 keys, and security keys (ssh-keygen -t ed25519-sk, or -t ecdsa-sk for an older one)."
            ))
        })
}

/// A private folder for the message to be signed, gone when it is dropped.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The signature file that `ssh-keygen -Y sign` makes over `message` with the key in `key`, in `namespace`.
/// The person touches the key while this waits.
///
/// # Errors
/// [`Fail::Ended`] when the person ended it, [`Fail::Failed`] when the tool could not sign.
pub fn sign(
    keygen: &Path,
    key: &str,
    namespace: Namespace,
    message: &[u8],
    tty: &mut dyn Tty,
) -> Result<Vec<u8>, Fail> {
    let nonce = sw_sig::new_id()
        .map_err(|_| Fail::Failed("No random bytes for a temporary folder.".to_owned()))?;
    let folder = Scratch(std::env::temp_dir().join(format!("sw-{}-{nonce}", std::process::id())));
    let made = DirBuilder::new().mode(0o700).create(&folder.0);
    made.map_err(|why| Fail::Failed(format!("Cannot make a temporary folder: {why}")))?;
    let file = folder.0.join("message");
    {
        use std::io::Write as _;
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .map_err(|why| Fail::Failed(format!("Cannot write the message: {why}")))?;
        out.write_all(message)
            .map_err(|why| Fail::Failed(format!("Cannot write the message: {why}")))?;
    }
    tty.say(&format!(
        "Signing with {}. Touch your key if it blinks.",
        keygen.display()
    ));
    let mut command = Command::new(keygen);
    command
        .args(["-Y", "sign", "-f", key, "-n", namespace.as_str()])
        .arg(&file);
    let ran = tty.run(&mut command).map_err(|why| match why.kind() {
        std::io::ErrorKind::Interrupted => Fail::Ended("Ended.".to_owned()),
        std::io::ErrorKind::TimedOut => {
            Fail::Failed("Nobody answered or touched the key for two minutes.".to_owned())
        }
        _ => Fail::Failed(format!("Cannot run {}: {why}", keygen.display())),
    })?;
    if ran.status.signal().is_some() {
        return Err(Fail::Ended("Ended.".to_owned()));
    }
    if !ran.status.success() {
        const WHY: &str = "a key that was not touched, a wrong PIN, a key that is not plugged in, or a wrong key file.";
        return Err(Fail::Failed(match ran.said {
            Some(said) => format!("ssh-keygen could not sign. It can be {WHY}\nIt said: {said}"),
            None => format!("ssh-keygen could not sign. What it said is above: {WHY}"),
        }));
    }
    let signature = file.with_extension("sig");
    let bytes = fs::read(&signature)
        .map_err(|why| Fail::Failed(format!("ssh-keygen left no signature: {why}")))?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{APPLE, INSTALL, find};
    use crate::Fail;

    fn folders() -> Vec<PathBuf> {
        ["/usr/bin", "/usr/local/bin", "/opt/other/bin"]
            .map(PathBuf::from)
            .to_vec()
    }

    #[test]
    fn ssh_keygen_found() {
        let has = |files: &'static [&'static str]| {
            move |file: &Path| files.iter().any(|f| Path::new(f) == file)
        };
        let apple_only = has(&[APPLE]);
        let both = has(&[
            APPLE,
            "/opt/homebrew/opt/openssh/bin/ssh-keygen",
            "/usr/local/opt/openssh/bin/ssh-keygen",
        ]);
        let intel = has(&[APPLE, "/usr/local/opt/openssh/bin/ssh-keygen"]);
        let on_path = has(&[APPLE, "/usr/local/bin/ssh-keygen"]);
        // The order: Homebrew on Apple silicon, Homebrew on Intel, the path.
        assert_eq!(
            find(true, &both, &folders()).unwrap(),
            Path::new("/opt/homebrew/opt/openssh/bin/ssh-keygen")
        );
        assert_eq!(
            find(true, &intel, &folders()).unwrap(),
            Path::new("/usr/local/opt/openssh/bin/ssh-keygen")
        );
        // Apple's own is refused on a Mac, with the command that mends it, whatever the path says.
        assert_eq!(
            find(true, &apple_only, &folders()),
            Err(Fail::Refused(INSTALL.to_owned()))
        );
        assert!(INSTALL.contains("brew install openssh"));
        // A copy somewhere else on the path is taken.
        assert_eq!(
            find(true, &on_path, &folders()).unwrap(),
            Path::new("/usr/local/bin/ssh-keygen")
        );
        // Elsewhere than a Mac, the path is all there is, and Apple's path is nothing special.
        assert_eq!(
            find(false, &apple_only, &folders()).unwrap(),
            Path::new(APPLE)
        );
        assert_eq!(find(false, &both, &folders()).unwrap(), Path::new(APPLE));
        let none = has(&[]);
        let Err(Fail::Refused(why)) = find(false, &none, &folders()) else {
            unreachable!("a refusal");
        };
        assert!(why.contains("ssh-keygen") && !why.contains("brew"), "{why}");
        // Homebrew's by its path is not looked for off a Mac.
        assert_eq!(find(false, &intel, &[]), Err(Fail::Refused(why)));
    }
}
