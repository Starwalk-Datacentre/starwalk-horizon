//! What a person types and what `sw` says back. A trait, so that a test types for them.

use std::io::{self, BufRead as _, IsTerminal as _, Read as _, Write as _};
use std::process::{Command, ExitStatus};

use rustix::termios::{self, LocalModes, OptionalActions};
use zeroize::Zeroizing;

/// The widest line `sw` assumes when it does not know the terminal's.
const DEFAULT_WIDTH: usize = 80;

/// How a program ended that asks the person something itself.
#[derive(Debug)]
pub struct Ran {
    /// Its status.
    pub status: ExitStatus,
    /// What it said, when the person did not see it yet.
    pub said: Option<String>,
}

/// A person at a terminal, or at StarWalk's window.
pub trait Tty {
    /// Asks for a passphrase. It is not shown as it is typed, and it is wiped when dropped.
    ///
    /// # Errors
    /// The terminal failed, or there is no one to ask.
    fn passphrase(&mut self, prompt: &str) -> io::Result<Zeroizing<String>>;

    /// Asks a question and reads one line of the answer, which is shown as it is typed. The end of the input is
    /// an empty answer.
    ///
    /// # Errors
    /// The terminal failed.
    fn line(&mut self, prompt: &str) -> io::Result<String>;

    /// A line of what `sw` is doing, for the person: on the error output, so that what `sw` prints for a
    /// program to read stays clean.
    fn say(&mut self, line: &str);

    /// A line that says something may be wrong with a server or with Horizon. In red, on a terminal that has colors.
    fn alarm(&mut self, line: &str) {
        self.say(line);
    }

    /// What `sw` prints for the person to read, such as an intent.
    fn show(&mut self, text: &str);

    /// How many columns a line may have.
    fn width(&self) -> usize;

    /// Runs a program that may ask the person for a PIN, and waits for a touch of their key.
    ///
    /// # Errors
    /// It does not start. `Interrupted` when the person ended it, `TimedOut` when they did nothing for too long.
    fn run(&mut self, command: &mut Command) -> io::Result<Ran> {
        let status = command.status()?;
        Ok(Ran { status, said: None })
    }
}

/// The real terminal: standard input, output and error.
#[derive(Debug, Default)]
pub struct Terminal;

impl Tty for Terminal {
    fn passphrase(&mut self, prompt: &str) -> io::Result<Zeroizing<String>> {
        let mut err = io::stderr().lock();
        write!(err, "{prompt}")?;
        err.flush()?;
        let stdin = rustix::stdio::stdin();
        // With a terminal, nothing is shown as it is typed. With a pipe there is nothing to hide.
        let before = if io::stdin().is_terminal() {
            let before = termios::tcgetattr(stdin)?;
            let mut quiet = before.clone();
            quiet.local_modes.remove(LocalModes::ECHO);
            termios::tcsetattr(stdin, OptionalActions::Flush, &quiet)?;
            Some(before)
        } else {
            None
        };
        // A buffer of the room a passphrase needs, so that it never grows and leaves a copy.
        let mut line = Zeroizing::new(String::with_capacity(512));
        let read = io::stdin().lock().read_line(&mut line);
        if let Some(before) = before {
            termios::tcsetattr(stdin, OptionalActions::Flush, &before)?;
            writeln!(err)?;
        }
        read?;
        let kept = line.trim_end_matches(['\n', '\r']).len();
        line.truncate(kept);
        Ok(line)
    }

    fn line(&mut self, prompt: &str) -> io::Result<String> {
        let mut err = io::stderr().lock();
        write!(err, "{prompt}")?;
        err.flush()?;
        let mut line = String::new();
        io::stdin().lock().take(512).read_line(&mut line)?;
        Ok(line.trim().to_owned())
    }

    fn say(&mut self, line: &str) {
        let _ = writeln!(io::stderr(), "{line}");
    }

    fn alarm(&mut self, line: &str) {
        // https://no-color.org, and what a terminal without colors calls itself.
        let plain = std::env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty())
            || std::env::var_os("TERM").is_none_or(|term| term == "dumb")
            || !io::stderr().is_terminal();
        if plain {
            self.say(line);
        } else {
            self.say(&format!("\u{1b}[31m{line}\u{1b}[0m"));
        }
    }

    fn show(&mut self, text: &str) {
        let _ = write!(io::stdout(), "{text}");
    }

    fn width(&self) -> usize {
        let stdout = rustix::stdio::stdout();
        if !io::stdout().is_terminal() {
            return DEFAULT_WIDTH;
        }
        termios::tcgetwinsize(stdout)
            .ok()
            .map(|size| usize::from(size.ws_col))
            .filter(|columns| *columns > 0)
            .unwrap_or(DEFAULT_WIDTH)
    }
}
