//! How `ssh-keygen` asks for a PIN or a passphrase where there is no terminal (contract C8 5.2).
//!
//! `ssh-keygen` starts a helper with its question as the only argument, and reads the answer from the helper's standard
//! output. The helper is `sw` itself. It hands the question over a socket to the `sw` that waits behind the window, and
//! gets the answer back the same way. So an answer stands in no argument, no environment, no file and no log.

use std::fs::{self, DirBuilder};
use std::io::{self, Read as _};
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::fs::DirBuilderExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use zeroize::Zeroizing;

/// The variable with the path of the socket. `sw` knows by it that it was started to ask.
pub const SOCKET: &str = "SW_ASK";
/// What OpenSSH says about the question: `none` is a notice that wants no answer, `confirm` a yes or no.
const HINT: &str = "SSH_ASKPASS_PROMPT";
/// The most bytes of a question.
const MOST_QUESTION: usize = 1024;
/// The most bytes of an answer.
pub const MOST_ANSWER: usize = 512;
/// How long a question may take to come in, once the helper is there.
const COMES: Duration = Duration::from_secs(5);

/// The place where the helper asks: a socket in a folder that only this user can enter. It goes when this is dropped.
#[derive(Debug)]
pub struct Desk {
    folder: PathBuf,
    listener: UnixListener,
}

impl Drop for Desk {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.folder);
    }
}

/// A question that waits for its answer.
#[derive(Debug)]
pub struct Question {
    /// What `ssh-keygen` asks, in printable characters.
    pub text: String,
    stream: UnixStream,
}

impl Desk {
    /// Opens one.
    ///
    /// # Errors
    /// The folder or the socket cannot be made.
    pub fn open() -> io::Result<Desk> {
        let nonce = sw_sig::new_id().map_err(|_| io::Error::other("no random bytes"))?;
        // The path of a socket has room for about a hundred bytes.
        let nonce: String = nonce.chars().take(16).collect();
        let folder = std::env::temp_dir().join(format!("sw-{nonce}"));
        DirBuilder::new().mode(0o700).create(&folder)?;
        let listener = UnixListener::bind(folder.join("ask")).and_then(|listener| {
            listener.set_nonblocking(true)?;
            Ok(listener)
        });
        match listener {
            Ok(listener) => Ok(Desk { folder, listener }),
            Err(why) => {
                let _ = fs::remove_dir_all(&folder);
                Err(why)
            }
        }
    }

    /// Makes a program ask here, with `helper` as the path of `sw`.
    pub fn serve(&self, command: &mut Command, helper: &Path) {
        command
            .env("SSH_ASKPASS", helper)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env(SOCKET, self.folder.join("ask"));
    }

    /// The question that waits, if there is one.
    ///
    /// # Errors
    /// The socket failed, or what came is no question.
    pub fn question(&self) -> io::Result<Option<Question>> {
        let mut stream = match self.listener.accept() {
            Ok((stream, _)) => stream,
            Err(why) if why.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(why) => return Err(why),
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(COMES))?;
        stream.set_write_timeout(Some(COMES))?;
        let mut bytes = Vec::new();
        (&mut stream)
            .take(MOST_QUESTION as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MOST_QUESTION {
            return Err(io::Error::other("a question that is too long"));
        }
        let text = String::from_utf8_lossy(&bytes);
        let text: String = text
            .chars()
            .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
            .collect();
        Ok(Some(Question {
            text: text.trim().to_owned(),
            stream,
        }))
    }
}

impl Question {
    /// Answers it.
    ///
    /// # Errors
    /// The helper is gone, or the answer is too long.
    pub fn answer(self, answer: &str) -> io::Result<()> {
        if answer.len() > MOST_ANSWER {
            return Err(io::Error::other("an answer that is too long"));
        }
        write_all(&self.stream, answer.as_bytes())
    }
}

/// Writes without a buffer in between, which would keep a copy.
fn write_all(to: impl AsFd, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        match rustix::io::write(&to, bytes) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(count) => bytes = bytes.get(count..).unwrap_or_default(),
            Err(rustix::io::Errno::INTR) => {}
            Err(why) => return Err(why.into()),
        }
    }
    Ok(())
}

/// What `sw` does when `ssh-keygen` starts it: hands the question on, and prints the answer.
///
/// # Errors
/// Nobody is there, or there is no answer. `ssh-keygen` then goes on without one, and says so.
pub fn helper(socket: &Path, question: &str) -> io::Result<()> {
    match std::env::var_os(HINT) {
        // Only that the key waits to be touched. The window says so already.
        Some(hint) if hint == "none" => return Ok(()),
        // The window never says yes for the person.
        Some(_) => return Err(io::Error::other("this wants a yes or no")),
        None => {}
    }
    let mut stream = UnixStream::connect(socket)?;
    let question = question.as_bytes();
    write_all(&stream, question.get(..MOST_QUESTION).unwrap_or(question))?;
    stream.shutdown(Shutdown::Write)?;
    // Room for the longest answer at once, so that it never grows and leaves a copy.
    let mut answer = Zeroizing::new([0_u8; MOST_ANSWER + 1]);
    let mut held = 0;
    loop {
        let room = answer.get_mut(held..).unwrap_or_default();
        match stream.read(room) {
            Ok(0) => break,
            Ok(count) => held += count,
            Err(why) if why.kind() == io::ErrorKind::Interrupted => {}
            Err(why) => return Err(why),
        }
    }
    if held == 0 || held > MOST_ANSWER {
        return Err(io::Error::other("no answer"));
    }
    let out = rustix::stdio::stdout();
    write_all(out, answer.get(..held).unwrap_or_default())?;
    write_all(out, b"\n")
}
