//! The `ssh` that `sw node add` and `sw node update` work through (C8 6): the person's own, with their settings. The server's host
//! key is read before any login. Once the person has confirmed it, `sw` accepts that key and no other, over one
//! connection for the whole command.
//!
//! What runs on the server is a few plain commands. Root takes no file that was sent before it has copied it
//! into a folder that only root can write and checked it against the digest made on this machine.

use std::fs::{self, DirBuilder};
use std::io::{Read, Write as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sw_release::Version;
use sw_sig::sha256;
use sw_text::base64;

use crate::Fail;
use crate::node::{HostKey, Look, Root, Server};
use crate::release::{INSTALLER, Release};

/// The most of what a command on the server may say that `sw` keeps.
const MOST_OUTPUT: u64 = 256 * 1024;
/// The longest one command may take. The longest is the upload of a release.
const LONGEST: Duration = Duration::from_secs(900);
/// The exit status of the first root command on Horizon's own machine.
const ON_HORIZON: i32 = 71;
/// The exit status of a server that has no [`SWN`].
const NO_SWN: i32 = 72;
/// The exit status of an update on a server that is not enrolled.
const NOT_ENROLLED: i32 = 73;
/// Root's command on a server since 0.2.0 (C10 4.6).
const SWN: &str = "/usr/bin/swn";

/// Options that every connection is made with: nothing is forwarded, and no setting of the person's can add a
/// host key to the ones that are accepted.
const ALWAYS: [&str; 15] = [
    "-x",
    "-a",
    "-oGlobalKnownHostsFile=/dev/null",
    "-oHashKnownHosts=no",
    "-oUpdateHostKeys=no",
    "-oIgnoreUnknown=KnownHostsCommand",
    "-oKnownHostsCommand=none",
    "-oVerifyHostKeyDNS=no",
    "-oNoHostAuthenticationForLocalhost=no",
    "-oPermitLocalCommand=no",
    "-oRemoteCommand=none",
    "-oClearAllForwardings=yes",
    "-oConnectTimeout=15",
    "-oServerAliveInterval=15",
    "-oServerAliveCountMax=4",
];

/// Options of the one call that reads the host key: no way to log in is offered, so it ends there.
const PROBE: [&str; 10] = [
    "-T",
    "-oBatchMode=yes",
    "-oStrictHostKeyChecking=accept-new",
    "-oControlMaster=no",
    "-oControlPath=none",
    "-oPubkeyAuthentication=no",
    "-oPasswordAuthentication=no",
    "-oKbdInteractiveAuthentication=no",
    "-oGSSAPIAuthentication=no",
    "-oHostbasedAuthentication=no",
];

/// What the second command of a server says about it. Every line that counts is `key=value`.
const LOOK: &str = r#"echo "arch=$(uname -m)"
echo "uid=$(id -u)"
sudo -n true >/dev/null 2>&1 && echo sudo=free
command -v sudo >/dev/null 2>&1 && echo sudo=there
systemctl is-enabled --quiet starwalk-node-priv-root.socket 2>/dev/null && echo node=installed
echo "node_version=$(/usr/lib/starwalk-node/starwalk-node version 2>/dev/null)"
sed -n 's/^node = /node_name=/p' /etc/starwalk-node/node.conf 2>/dev/null
test -e /etc/starwalk/horizon.conf && echo horizon=here
test -e /etc/starwalk-node/policy && echo policy=there
test -e /etc/starwalk-node/owner && echo owner=there
(. /etc/os-release && echo "id=$ID" && echo "release=$VERSION_ID") 2>/dev/null
echo "podman=$(podman --version 2>/dev/null)"
echo "systemd=$(systemctl --version 2>/dev/null | head -n 1)"
true"#;

/// What a command ended with.
#[derive(Debug)]
struct Ran {
    status: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl Ran {
    fn ok(&self) -> bool {
        self.status == Some(0)
    }

    /// What it said, for the person: printable, and not endless.
    fn said(&self) -> String {
        let mut text = clean(&self.stderr);
        text.push_str(&clean(&self.stdout));
        text.trim().to_owned()
    }
}

/// What a server said, with anything that is not plain text made harmless for a terminal.
fn clean(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' || c == '\n' {
                c
            } else {
                '?'
            }
        })
        .take(4000)
        .collect()
}

/// What a command said, up to a bound. The rest is read and dropped, so that the command is never left waiting.
fn bounded(stream: Option<impl Read>) -> std::io::Result<Vec<u8>> {
    let mut kept = Vec::new();
    if let Some(mut stream) = stream {
        stream.by_ref().take(MOST_OUTPUT).read_to_end(&mut kept)?;
        std::io::copy(&mut stream, &mut std::io::sink())?;
    }
    Ok(kept)
}

/// Runs a command with a bound on what it may say and on how long it may take. The server is not trusted: it
/// gets no way to fill this computer's memory or disk, or to hold `sw` for ever.
fn capture(command: &mut Command, input: Option<&[u8]>, longest: Duration) -> Result<Ran, Fail> {
    let failed = |why: std::io::Error| Fail::Failed(format!("Cannot run ssh: {why}"));
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(failed)?;
    let (stdin, out, err) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    std::thread::scope(|scope| {
        // Written and read side by side: a server that talks before it listens cannot make both sides wait.
        if let (Some(bytes), Some(mut stdin)) = (input, stdin) {
            // A server that stops reading ends the command, and its status says so.
            scope.spawn(move || drop(stdin.write_all(bytes)));
        }
        let out = scope.spawn(|| bounded(out));
        let err = scope.spawn(|| bounded(err));
        let until = Instant::now() + longest;
        let status = loop {
            if let Some(status) = child.try_wait().map_err(failed)? {
                break status;
            }
            if Instant::now() >= until {
                // The reads end when the command does.
                let _ = child.kill();
                let _ = child.wait();
                return Err(Fail::Failed(
                    "The server took too long to answer, so sw stopped waiting.".to_owned(),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let gone = || Fail::Failed("Cannot read what ssh said.".to_owned());
        Ok(Ran {
            status: status.code(),
            stdout: out.join().map_err(|_| gone())?.map_err(failed)?,
            stderr: err.join().map_err(|_| gone())?.map_err(failed)?,
        })
    })
}

/// A word of a command, so that no shell on the way reads anything into it.
fn quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// `user@host` or `host`, as `ssh` takes it: nothing that could be read as an option.
pub(crate) fn destination(text: &str) -> Result<(), Fail> {
    let plain = |part: &str| {
        !part.is_empty()
            && !part.starts_with('-')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    let good = match text.split_once('@') {
        Some((user, host)) => plain(user) && plain(host),
        None => plain(text),
    };
    if good && text.len() <= 255 {
        Ok(())
    } else {
        Err(Fail::Refused(format!(
            "{text} is not a server for ssh. Write it as user@host, such as admin@10.0.0.33. A port or a key goes in ~/.ssh/config."
        )))
    }
}

/// Where the root command leaves the enrolment, for the person to read.
fn outbox(token: &str) -> String {
    format!("/run/starwalk-enrol-{token}")
}

/// What was sent for an installation: the folder on the server and the release in it.
struct Sent<'a> {
    folder: &'a str,
    release: &'a Release,
}

/// The first command that root runs: the installation, when there is one, and the start of the enrolment.
fn begin_script(token: &str, sent: Option<&Sent<'_>>, node: &str, replace: bool) -> String {
    let outbox = outbox(token);
    let mut script = format!("{}mkdir -m 0755 {outbox}\n", first_lines());
    if let Some(sent) = sent {
        script.push_str(&install_lines(sent));
    }
    let replace = if replace { " --replace" } else { "" };
    script.push_str(&format!(
        "s=0\n\
         /usr/lib/starwalk-node/starwalk-node-priv enrol-begin {node}{replace} >{outbox}/enrol 2>{outbox}/error || s=$?\n\
         chmod 0644 {outbox}/enrol {outbox}/error\n\
         exit $s\n"
    ));
    script
}

/// What root checks first, on every server: Horizon's own machine is never changed from here.
fn first_lines() -> String {
    format!("set -eu\numask 022\ntest ! -e /etc/starwalk/horizon.conf || exit {ON_HORIZON}\n")
}

/// The installation of what was sent, copied and checked first. The installer replaces the software of a server that is
/// enrolled and leaves its keys, its rules and its apps alone (C9 9).
fn install_lines(sent: &Sent<'_>) -> String {
    let archive = quote(&format!("{}/release.tar.gz", sent.folder));
    let installer = quote(&format!("{}/{INSTALLER}", sent.folder));
    let name = &sent.release.name;
    format!(
        "d=$(mktemp -d /var/lib/starwalk-install.XXXXXXXXXX)\n\
             trap 'rm -rf \"$d\"' EXIT\n\
             cp -- {archive} {installer} \"$d/\"\n\
             cd \"$d\"\n\
             echo '{}  release.tar.gz' | sha256sum -c --quiet -\n\
             echo '{}  {INSTALLER}' | sha256sum -c --quiet -\n\
             tar -xzf release.tar.gz --no-same-owner --strip-components=2 --wildcards '{name}/bin/starwalk-node*'\n\
             sh {INSTALLER}\n\
             cd /\n",
        hex(&sent.release.archive_digest),
        hex(&sent.release.installer_digest),
    )
}

/// The one command that root runs for an update. An installation that is not enrolled is not one to update.
fn update_script(sent: &Sent<'_>) -> String {
    format!(
        "{}test -e /etc/starwalk-node/node.conf || exit {NOT_ENROLLED}\n{}",
        first_lines(),
        install_lines(sent)
    )
}

/// Root's command on the server, each word on its own.
fn swn_script(words: &[&str]) -> String {
    let words: Vec<String> = words.iter().map(|word| quote(word)).collect();
    format!(
        "test -x {SWN} || exit {NO_SWN}\nexec {SWN} {}\n",
        words.join(" ")
    )
}

/// The second command that root runs: the end of the enrolment, from the request frame that was sent.
fn finish_script(token: &str, folder: &str, digest: &[u8; 32]) -> String {
    let outbox = outbox(token);
    let finish = quote(&format!("{folder}/finish"));
    format!(
        "set -eu\n\
         umask 022\n\
         d=$(mktemp -d /var/lib/starwalk-install.XXXXXXXXXX)\n\
         trap 'rm -rf \"$d\" {outbox}' EXIT\n\
         cp -- {finish} \"$d/finish\"\n\
         cd \"$d\"\n\
         echo '{}  finish' | sha256sum -c --quiet -\n\
         /usr/lib/starwalk-node/starwalk-node-priv enrol-finish <finish\n",
        hex(digest)
    )
}

/// `podman version 5.4.2` and `systemd 257 (257.7-1)` as the person reads them.
fn version(line: &str, parts: usize) -> Option<String> {
    let number = line
        .split_ascii_whitespace()
        .find(|word| word.starts_with(|c: char| c.is_ascii_digit()))?;
    Some(number.split('.').take(parts).collect::<Vec<_>>().join("."))
}

/// What the lines of [`LOOK`] say. The server is not trusted: a line that does not read is left out.
fn read_look(text: &str) -> Look {
    let value = |key: &str| {
        text.lines()
            .filter_map(|line| line.split_once('='))
            .find(|(name, _)| *name == key)
            .map(|(_, value)| clean(value.as_bytes()).chars().take(80).collect::<String>())
            .unwrap_or_default()
    };
    let has = |line: &str| text.lines().any(|l| l == line);
    let mut id = value("id");
    if let Some(first) = id.get_mut(..1) {
        first.make_ascii_uppercase();
    }
    let mut system = format!("{id} {}", value("release")).trim().to_owned();
    if system.is_empty() {
        system = "Linux".to_owned();
    }
    system.push_str(&match version(&value("podman"), 2) {
        Some(podman) => format!(", rootless Podman {podman}"),
        None => ", no Podman".to_owned(),
    });
    if let Some(systemd) = version(&value("systemd"), 1) {
        system.push_str(&format!(", systemd {systemd}"));
    }
    let root = if value("uid") == "0" {
        Some(Root::Direct)
    } else if has("sudo=free") {
        Some(Root::Sudo)
    } else if has("sudo=there") {
        Some(Root::Asks)
    } else {
        None
    };
    Look {
        arch: match value("arch").as_str() {
            "arm64" => "aarch64".to_owned(),
            other => other.to_owned(),
        },
        system,
        root,
        node: Some(value("node_name")).filter(|name| !name.is_empty()),
        installed: has("node=installed"),
        version: value("node_version")
            .strip_prefix("starwalk-node ")
            .and_then(Version::parse),
        horizon: has("horizon=here"),
        policy: None,
        owner: has("owner=there"),
    }
}

/// One server, over the person's own `ssh`.
#[derive(Debug)]
pub struct Ssh {
    program: PathBuf,
    destination: String,
    /// A private folder on this machine: the host key, and the socket of the connection.
    folder: PathBuf,
    /// Names the folder on the server where root leaves the enrolment.
    token: String,
    /// The person's folder on the server, where files are sent.
    sent: Option<String>,
    connected: bool,
}

impl Ssh {
    /// The server `destination`, as `ssh` takes it. Nothing is opened yet.
    ///
    /// # Errors
    /// [`Fail::Refused`] for a destination that is not one.
    pub fn new(destination: &str) -> Result<Ssh, Fail> {
        self::destination(destination)?;
        let token = sw_sig::new_id()
            .map_err(|_| Fail::Failed("No random bytes for a temporary folder.".to_owned()))?;
        // Short, because the path of a socket is.
        let folder = PathBuf::from(format!("/tmp/sw-{token}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&folder)
            .map_err(|why| Fail::Failed(format!("Cannot make a temporary folder: {why}")))?;
        Ok(Ssh {
            program: PathBuf::from("ssh"),
            destination: destination.to_owned(),
            folder,
            token,
            sent: None,
            connected: false,
        })
    }

    fn command(&self, options: &[&str]) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(ALWAYS)
            .arg(format!(
                "-oUserKnownHostsFile={}",
                self.folder.join("known_hosts").display()
            ))
            .args(options);
        command
    }

    /// A connection that takes the confirmed host key and no other, and is shared by every command.
    fn confirmed(&self, options: &[&str]) -> Command {
        let mut command = self.command(&["-oStrictHostKeyChecking=yes"]);
        command
            .arg(format!("-oControlPath={}", self.folder.join("c").display()))
            .args(options);
        command
    }

    /// Runs a command with nothing shown, and keeps what it says within bounds.
    fn capture(&self, mut command: Command, input: Option<&[u8]>) -> Result<Ran, Fail> {
        capture(&mut command, input, LONGEST)
    }

    /// Runs commands on the server as the person.
    fn run(&self, script: &str, input: Option<&[u8]>) -> Result<Ran, Fail> {
        let mut command = self.confirmed(&["-T", "-oControlMaster=no", "--", &self.destination]);
        command.arg(format!("/bin/sh -c {}", quote(script)));
        self.capture(command, input)
    }

    /// Runs commands on the server as root. Where `sudo` asks for a password, it asks the person on a terminal
    /// of the server, and `sw` sees neither the question nor the answer.
    fn root(&self, root: Root, script: &str) -> Result<Ran, Fail> {
        let script = quote(script);
        let remote = match root {
            Root::Direct => format!("/bin/sh -c {script}"),
            Root::Sudo => format!("sudo -n /bin/sh -c {script}"),
            Root::Asks => format!("sudo /bin/sh -c {script}"),
        };
        if root != Root::Asks {
            let mut command =
                self.confirmed(&["-T", "-oControlMaster=no", "--", &self.destination]);
            command.arg(remote);
            return self.capture(command, None);
        }
        let mut command = self.confirmed(&[
            "-tt",
            "-oEscapeChar=none",
            "-oControlMaster=no",
            "--",
            &self.destination,
        ]);
        let status = command
            .arg(remote)
            .status()
            .map_err(|why| Fail::Failed(format!("Cannot run ssh: {why}")))?;
        Ok(Ran {
            status: status.code(),
            stdout: Vec::new(),
            stderr: Vec::new(),
        })
    }

    /// The person's folder on the server, made once.
    fn folder_there(&mut self) -> Result<String, Fail> {
        if let Some(folder) = &self.sent {
            return Ok(folder.clone());
        }
        let ran = self.run("umask 077 && mktemp -d", None)?;
        let text = String::from_utf8_lossy(&ran.stdout).into_owned();
        let folder = text
            .lines()
            .rfind(|line| !line.is_empty())
            .filter(|line| {
                ran.ok()
                    && line.starts_with('/')
                    && line.len() <= 200
                    && line
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
            })
            .ok_or_else(|| {
                Fail::Failed(format!(
                    "The server could not make a temporary folder. {}",
                    ran.said()
                ))
            })?
            .to_owned();
        self.sent = Some(folder.clone());
        Ok(folder)
    }

    fn send(&mut self, name: &str, bytes: &[u8]) -> Result<String, Fail> {
        let folder = self.folder_there()?;
        let path = quote(&format!("{folder}/{name}"));
        let ran = self.run(&format!("umask 077 && cat >{path}"), Some(bytes))?;
        if ran.ok() {
            Ok(folder)
        } else {
            Err(Fail::Failed(format!(
                "Could not send {name} to the server. {}",
                ran.said()
            )))
        }
    }

    /// What root left in a file of the outbox.
    fn left(&self, name: &str) -> Result<Ran, Fail> {
        self.run(&format!("cat {}/{name}", outbox(&self.token)), None)
    }
}

impl Server for Ssh {
    fn host_key(&mut self) -> Result<HostKey, Fail> {
        let mut command = self.command(&PROBE);
        command.args(["--", &self.destination, "true"]);
        // It ends with a refusal to log in. What counts is the key that it saw on the way.
        let ran = self.capture(command, None)?;
        let known = fs::read_to_string(self.folder.join("known_hosts")).unwrap_or_default();
        let held = known.lines().find_map(|line| {
            let mut words = line.split_ascii_whitespace();
            let (_, kind, blob) = (words.next()?, words.next()?, words.next()?);
            let blob = base64::decode(blob.as_bytes())?;
            Some((kind.to_owned(), sha256(&blob).ok()?))
        });
        let (kind, digest) = held.ok_or_else(|| {
            Fail::Failed(format!(
                "ssh could not reach {}. {}",
                self.destination,
                ran.said()
            ))
        })?;
        Ok(HostKey {
            kind: match kind.as_str() {
                "ssh-ed25519" => "ED25519".to_owned(),
                "ssh-rsa" => "RSA".to_owned(),
                k if k.starts_with("ecdsa-") => "ECDSA".to_owned(),
                other => clean(other.as_bytes()),
            },
            fingerprint: format!("SHA256:{}", base64::encode(&digest).trim_end_matches('=')),
        })
    }

    fn look(&mut self) -> Result<Look, Fail> {
        // The one log in, which the person may have to unlock a key for. Every later command goes through it.
        let status = self
            .confirmed(&[
                "-oControlMaster=yes",
                "-oControlPersist=60",
                "-N",
                "-f",
                "--",
                &self.destination,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .map_err(|why| Fail::Failed(format!("Cannot run ssh: {why}")))?;
        if !status.success() {
            return Err(Fail::Failed(format!(
                "ssh could not log in to {}. What it said is above.",
                self.destination
            )));
        }
        self.connected = true;
        let ran = self.run(LOOK, None)?;
        if !ran.ok() {
            return Err(Fail::Failed(format!(
                "Could not look at the server. {}",
                ran.said()
            )));
        }
        let text = String::from_utf8_lossy(&ran.stdout);
        let mut look = read_look(&text);
        if text.lines().any(|line| line == "policy=there") {
            let policy = self.run("cat /etc/starwalk-node/policy", None)?;
            if !policy.ok() {
                return Err(Fail::Failed(format!(
                    "Could not read the server's policy. {} Nothing was changed on the server.",
                    policy.said()
                )));
            }
            look.policy = Some(policy.stdout);
        }
        Ok(look)
    }

    fn begin(
        &mut self,
        root: Root,
        release: Option<&Release>,
        node: &str,
        replace: bool,
    ) -> Result<Vec<u8>, Fail> {
        let folder = match release {
            Some(release) => {
                self.send("release.tar.gz", &release.archive)?;
                Some(self.send(INSTALLER, &release.installer)?)
            }
            None => None,
        };
        let sent = folder
            .as_deref()
            .zip(release)
            .map(|(folder, release)| Sent { folder, release });
        let script = begin_script(&self.token, sent.as_ref(), node, replace);
        let ran = self.root(root, &script)?;
        if ran.status == Some(ON_HORIZON) {
            return Err(Fail::Refused(
                "That server runs Horizon. One machine for both is chosen at setup, not here."
                    .to_owned(),
            ));
        }
        if !ran.ok() {
            let helper = self.left("error")?;
            let why = clean(&helper.stdout);
            let why = why.trim();
            return Err(Fail::Failed(if why.contains("already_enrolled") {
                "The server is enrolled already. To enrol it again, add --replace.".to_owned()
            } else {
                format!(
                    "The server could not start the enrolment. {why} {}",
                    ran.said()
                )
                .trim_end()
                .to_owned()
            }));
        }
        let enrol = self.left("enrol")?;
        if !enrol.ok() {
            return Err(Fail::Failed(format!(
                "Could not read the server's enrolment. {}",
                enrol.said()
            )));
        }
        Ok(enrol.stdout)
    }

    fn update(&mut self, root: Root, release: &Release) -> Result<(), Fail> {
        self.send("release.tar.gz", &release.archive)?;
        let folder = self.send(INSTALLER, &release.installer)?;
        let sent = Sent {
            folder: &folder,
            release,
        };
        let ran = self.root(root, &update_script(&sent))?;
        match ran.status {
            Some(0) => Ok(()),
            Some(ON_HORIZON) => Err(Fail::Refused(
                "That server runs Horizon. Root updates it there, with the node installer of the new release. Nothing was changed."
                    .to_owned(),
            )),
            Some(NOT_ENROLLED) => Err(Fail::Refused(
                "That server is not enrolled. Nothing was changed.".to_owned(),
            )),
            _ => Err(Fail::Failed(
                format!("The server did not take the update. {}", ran.said())
                    .trim_end()
                    .to_owned(),
            )),
        }
    }

    fn finish(&mut self, root: Root, frame: &[u8]) -> Result<(), Fail> {
        let folder = self.send("finish", frame)?;
        let digest = sha256(frame).map_err(|_| Fail::Failed("No hash.".to_owned()))?;
        let ran = self.root(root, &finish_script(&self.token, &folder, &digest))?;
        if ran.ok() {
            Ok(())
        } else {
            Err(Fail::Failed(format!(
                "The server did not finish the enrolment. {}",
                ran.said()
            )))
        }
    }

    fn swn(&mut self, root: Root, words: &[&str]) -> Result<String, Fail> {
        let ran = self.root(root, &swn_script(words))?;
        match ran.status {
            Some(0) => Ok(clean(&ran.stdout)),
            Some(NO_SWN) => Err(Fail::Refused(
                "That server has older software, without this command. Update it first.".to_owned(),
            )),
            _ => Err(Fail::Failed(match ran.said() {
                // Where sudo asked for a password, the person has seen what it said.
                said if said.is_empty() => "The server did not do it.".to_owned(),
                said => said,
            })),
        }
    }
}

impl Drop for Ssh {
    fn drop(&mut self) {
        if let Some(folder) = self.sent.take() {
            let _ = self.run(&format!("rm -rf -- {}", quote(&folder)), None);
        }
        if self.connected {
            let command = self.confirmed(&["-O", "exit", "--", &self.destination]);
            let _ = self.capture(command, None);
        }
        let _ = fs::remove_dir_all(&self.folder);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::process::Command;
    use std::time::{Duration, Instant};

    use super::{
        Sent, Version, begin_script, capture, destination, finish_script, quote, read_look,
        swn_script, update_script,
    };
    use crate::node::Root;
    use crate::release::Release;

    /// A shell reads a quoted word back as it was.
    #[test]
    fn a_quoted_word_is_one_word_to_a_shell() {
        for word in [
            "plain",
            "it's",
            "a b\n$(id) `id` \"x\" \\ ;&|",
            "''",
            "trap 'rm -rf \"$d\"' EXIT",
        ] {
            let out = Command::new("/bin/sh")
                .args(["-c", &format!("printf %s {}", quote(word))])
                .output()
                .unwrap();
            assert_eq!(String::from_utf8(out.stdout).unwrap(), word);
        }
    }

    #[test]
    fn a_destination_is_never_an_option() {
        for good in ["web-1", "you@10.0.0.33", "root@web.example.com", "my_box"] {
            destination(good).unwrap();
        }
        for bad in [
            "",
            "-oProxyCommand=x",
            "you@-x",
            "-l@host",
            "a b",
            "a@b@c",
            "host;id",
            "ssh://host:22",
            "@host",
            "you@",
        ] {
            assert!(destination(bad).is_err(), "{bad}");
        }
    }

    /// The commands of root parse, check what was sent before using it, and name nothing that was not checked.
    /// A server that says too much is cut at the bound, and one that never ends is given up on.
    #[test]
    fn a_server_cannot_flood_or_hold_sw() {
        let shell = |script: &str| {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            command
        };
        let flood = "i=0; while [ $i -lt 6000 ]; do printf '%0100d\n' $i; printf '%0100d\n' $i >&2; i=$((i+1)); done";
        let ran = capture(&mut shell(flood), None, Duration::from_secs(60)).unwrap();
        assert_eq!(ran.status, Some(0));
        assert_eq!(ran.stdout.len(), 256 * 1024);
        assert_eq!(ran.stderr.len(), 256 * 1024);
        // More input than a pipe holds, to a command that talks before it reads.
        let input = vec![b'x'; 1 << 20];
        let ran = capture(
            &mut shell("printf '%0100000d' 0; wc -c"),
            Some(&input),
            Duration::from_secs(60),
        )
        .unwrap();
        assert!(
            String::from_utf8_lossy(&ran.stdout)
                .trim_end()
                .ends_with("1048576")
        );
        let started = Instant::now();
        assert!(
            capture(
                &mut shell("exec sleep 30"),
                None,
                Duration::from_millis(200)
            )
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    /// Nothing that a person types becomes a command of its own on the server.
    #[test]
    fn the_words_of_swn_stay_words() {
        assert_eq!(
            swn_script(&["stop", "shop; id"]),
            "test -x /usr/bin/swn || exit 72\nexec /usr/bin/swn 'stop' 'shop; id'\n"
        );
    }

    #[test]
    fn what_root_runs() {
        let release = Release {
            name: "starwalk-0.1.0-aarch64".to_owned(),
            archive: Vec::new(),
            archive_digest: [0xab; 32],
            installer: Vec::new(),
            installer_digest: [0xcd; 32],
        };
        let sent = Sent {
            folder: "/tmp/tmp.abc",
            release: &release,
        };
        let install = begin_script("t0k3n", Some(&sent), "app-3", false);
        let again = begin_script("t0k3n", None, "app-3", true);
        let finish = finish_script("t0k3n", "/tmp/tmp.abc", &[0xef; 32]);
        let update = update_script(&sent);
        for script in [&install, &again, &finish, &update] {
            let parsed = Command::new("/bin/sh")
                .args(["-n", "-c", script])
                .status()
                .unwrap();
            assert!(parsed.success(), "{script}");
        }
        let order = |script: &str, words: &[&str]| {
            let at: Vec<usize> = words
                .iter()
                .map(|w| script.find(w).unwrap_or_else(|| panic!("{w}\n{script}")))
                .collect();
            assert!(at.is_sorted(), "{script}");
        };
        order(
            &install,
            &[
                "horizon.conf || exit 71",
                "mktemp -d /var/lib/",
                "cp -- '/tmp/tmp.abc/release.tar.gz' '/tmp/tmp.abc/node-install.sh'",
                &format!("{}  release.tar.gz' | sha256sum -c", "ab".repeat(32)),
                &format!("{}  node-install.sh' | sha256sum -c", "cd".repeat(32)),
                "--wildcards 'starwalk-0.1.0-aarch64/bin/starwalk-node*'",
                "sh node-install.sh",
                "enrol-begin app-3 >/run/starwalk-enrol-t0k3n/enrol",
            ],
        );
        assert!(!install.contains("--replace"));
        assert!(again.contains("enrol-begin app-3 --replace >"));
        assert!(!again.contains("sha256sum") && !again.contains("node-install"));
        // An update checks the same, and does nothing with the enrolment.
        order(
            &update,
            &[
                "horizon.conf || exit 71",
                "node.conf || exit 73",
                "cp -- '/tmp/tmp.abc/release.tar.gz' '/tmp/tmp.abc/node-install.sh'",
                &format!("{}  release.tar.gz' | sha256sum -c", "ab".repeat(32)),
                &format!("{}  node-install.sh' | sha256sum -c", "cd".repeat(32)),
                "sh node-install.sh",
            ],
        );
        assert!(!update.contains("enrol-"), "{update}");
        order(
            &finish,
            &[
                "cp -- '/tmp/tmp.abc/finish'",
                &format!("{}  finish' | sha256sum -c", "ef".repeat(32)),
                "enrol-finish <finish",
            ],
        );
    }

    #[test]
    fn a_server_is_read_from_its_lines_only() {
        let debian = read_look(
            "Welcome to the server\narch=aarch64\nuid=1000\nsudo=there\nid=debian\nrelease=13\n\
             podman=podman version 5.4.2\nsystemd=systemd 257 (257.7-1)\n",
        );
        assert_eq!(debian.system, "Debian 13, rootless Podman 5.4, systemd 257");
        assert_eq!(
            (debian.arch.as_str(), debian.root),
            ("aarch64", Some(Root::Asks))
        );
        assert!(!debian.installed && debian.version.is_none() && !debian.horizon && !debian.owner);
        let ubuntu = read_look(
            "arch=x86_64\nuid=1000\nsudo=free\nsudo=there\nnode=installed\nnode_version=starwalk-node 0.2.0-rc.1\nnode_name=app-2\nhorizon=here\nid=ubuntu\n\
             policy=there\nowner=there\nrelease=24.04\npodman=\nsystemd=\n",
        );
        assert_eq!(ubuntu.system, "Ubuntu 24.04, no Podman");
        assert_eq!(ubuntu.root, Some(Root::Sudo));
        assert!(ubuntu.installed && ubuntu.horizon && ubuntu.owner);
        assert_eq!((debian.node, ubuntu.node.as_deref()), (None, Some("app-2")));
        assert_eq!(ubuntu.version, Version::parse("0.2.0-rc.1"));
        // The policy itself is read by a command of its own.
        assert_eq!(ubuntu.policy, None);
        let root = read_look("arch=arm64\nuid=0\n");
        assert_eq!(
            (root.arch.as_str(), root.root),
            ("aarch64", Some(Root::Direct))
        );
        let nothing = read_look("\u{1b}[31mid=\u{7}evil\n");
        assert_eq!(nothing.root, None);
        assert!(!nothing.system.contains('\u{1b}'));
    }
}
