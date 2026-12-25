//! The programs that the helper's actions run: fixed paths with fixed arguments, each with a time
//! limit. Both output streams are kept together, in their order, up to a bound.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// The most bytes of output that are kept.
pub const MAX_OUTPUT: usize = 256 * 1024;

/// A program that did not do what was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failed {
    /// Its exit status, or `None` when it was stopped or could not start.
    pub status: Option<i32>,
    /// What it printed. It may hold bytes from outside, so it is cleaned before it is logged.
    pub said: String,
}

/// Runs the fixed programs. Tests record what is run and answer as a node would.
pub trait Commands: Send + Sync + 'static {
    /// Runs a program and gives what it printed. It gets at most `within`, and is then stopped.
    ///
    /// # Errors
    /// It could not start, did not end in time, or ended with another status than 0.
    fn run(&self, program: &str, args: &[&str], within: Duration) -> Result<Vec<u8>, Failed> {
        self.run_with(program, args, &[], within)
    }

    /// As [`Commands::run`], with bytes for its standard input. What somebody asked for goes this way, and never into
    /// the arguments, which every user of the server can see. It is short: a pipe has to hold it.
    ///
    /// # Errors
    /// As [`Commands::run`].
    fn run_with(
        &self,
        program: &str,
        args: &[&str],
        input: &[u8],
        within: Duration,
    ) -> Result<Vec<u8>, Failed>;
}

/// Podman's version, asked as C9 9 says: by the system's manager, as a throwaway user with a
/// home, outside the helper's sandbox, in at most 10 seconds.
pub fn podman_version<C: Commands + ?Sized>(commands: &C, within: Duration) -> Option<String> {
    let args = [
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        "-p",
        "DynamicUser=yes",
        "-p",
        "PrivateTmp=yes",
        "-p",
        "RuntimeMaxSec=10",
        "-E",
        "HOME=/tmp",
        "/usr/bin/podman",
        "--version",
    ];
    let said = commands
        .run(
            "/usr/bin/systemd-run",
            &args,
            within.min(Duration::from_secs(15)),
        )
        .ok()?;
    String::from_utf8_lossy(&said)
        .lines()
        .find_map(|l| l.trim().strip_prefix("podman version ").map(str::to_owned))
}

/// The programs of this machine.
#[derive(Clone, Copy, Debug, Default)]
pub struct Programs;

fn cannot(error: io::Error) -> Failed {
    Failed {
        status: None,
        said: error.to_string(),
    }
}

impl Commands for Programs {
    fn run_with(
        &self,
        program: &str,
        args: &[&str],
        input: &[u8],
        within: Duration,
    ) -> Result<Vec<u8>, Failed> {
        let (mut reader, writer) = io::pipe().map_err(cannot)?;
        let mut child = {
            let mut command = Command::new(program);
            command
                .args(args)
                .current_dir("/")
                .stdin(if input.is_empty() {
                    Stdio::null()
                } else {
                    Stdio::piped()
                })
                .stdout(writer.try_clone().map_err(cannot)?)
                .stderr(writer);
            // The command is dropped here, so that only the child holds the pipe's ends.
            command.spawn().map_err(cannot)?
        };
        if let Some(mut pipe) = child.stdin.take() {
            // A program that ended before it read this says so with its status.
            let _ = pipe.write_all(input);
        }
        let kept = Arc::new(Mutex::new(Vec::new()));
        let filling = kept.clone();
        let (ended, done) = mpsc::channel();
        thread::Builder::new()
            .name("starwalk-output".to_owned())
            .spawn(move || {
                let mut chunk = [0u8; 4096];
                while let Ok(read @ 1..) = reader.read(&mut chunk) {
                    if let Ok(mut kept) = filling.lock() {
                        let room = MAX_OUTPUT.saturating_sub(kept.len()).min(read);
                        kept.extend_from_slice(chunk.get(..room).unwrap_or_default());
                    }
                }
                let _ = ended.send(());
            })
            .map_err(cannot)?;
        let until = Instant::now() + within;
        let status = loop {
            if let Some(status) = child.try_wait().map_err(cannot)? {
                break Some(status);
            }
            if Instant::now() >= until {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            thread::sleep(Duration::from_millis(20));
        };
        // What the program left running may hold the pipe: what has come is what there is.
        let _ = done.recv_timeout(Duration::from_secs(1));
        let kept = kept.lock().map(|kept| kept.clone()).unwrap_or_default();
        let failed = |status| Failed {
            status,
            said: String::from_utf8_lossy(&kept).into_owned(),
        };
        match status {
            Some(status) if status.success() => Ok(kept),
            Some(status) => Err(failed(status.code())),
            None => Err(failed(None)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Commands, MAX_OUTPUT, Programs};

    #[test]
    fn output_status_and_time_are_bounded() {
        let soon = Duration::from_secs(5);
        let run = |program, args: &[&str]| Programs.run(program, args, soon);
        assert_eq!(run("/bin/echo", &["one"]).unwrap(), b"one\n");
        let told = Programs.run_with("/bin/cat", &[], b"said\n", soon);
        assert_eq!(told.unwrap(), b"said\n");
        // A program that does not listen is no trouble.
        let deaf = Programs.run_with("/bin/echo", &["two"], b"said\n", soon);
        assert_eq!(deaf.unwrap(), b"two\n");
        // What goes to the other stream is kept too.
        let failed = run("/bin/ls", &["/nowhere/at/all"]).unwrap_err();
        assert!(failed.status.is_some_and(|status| status != 0));
        assert!(failed.said.contains("nowhere"), "{}", failed.said);
        // A program that does not end is stopped, and what it printed is bounded.
        let started = Instant::now();
        let endless = Programs
            .run("/usr/bin/yes", &[], Duration::from_millis(300))
            .unwrap_err();
        assert_eq!((endless.status, endless.said.len()), (None, MAX_OUTPUT));
        assert!(started.elapsed() < Duration::from_secs(5));
        let flood = run("/usr/bin/head", &["-c", "1000000", "/dev/zero"]).unwrap();
        assert_eq!(flood.len(), MAX_OUTPUT);
        assert_eq!(run("/nowhere/at/all", &[]).unwrap_err().status, None);
    }
}
