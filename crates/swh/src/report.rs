//! What `swh` prints: the installer's numbered steps in core's style, and plain lines.

use std::io::Write;

/// The writer of an install, with whether it is a terminal.
pub struct Report<'a> {
    out: &'a mut dyn Write,
    tty: bool,
}

/// How many steps the installer has (C9 5.1).
const STEPS: u32 = 6;

impl std::fmt::Debug for Report<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Report")
            .field("tty", &self.tty)
            .finish_non_exhaustive()
    }
}

impl<'a> Report<'a> {
    pub fn new(out: &'a mut dyn Write, tty: bool) -> Report<'a> {
        Report { out, tty }
    }

    fn write(&mut self, text: &str) {
        // Nothing to do if the terminal is gone.
        let _ = self.out.write_all(text.as_bytes());
        let _ = self.out.flush();
    }

    pub fn line(&mut self, text: &str) {
        self.write(&format!("{text}\n"));
    }

    /// A step that has started. Shown on a terminal only.
    pub fn begin(&mut self, step: u32, name: &str) {
        if self.tty {
            self.write(&format!("[{step}/{STEPS}] · {name}"));
        }
    }

    /// The same step, done.
    pub fn done(&mut self, step: u32, name: &str, detail: &str) {
        let (mark, back) = if self.tty { ("✓", "\r") } else { ("ok", "") };
        self.line(&format!("{back}[{step}/{STEPS}] {mark} {name:<26}{detail}"));
    }

    /// The step that failed. Why is said by the caller.
    pub fn failed(&mut self, step: u32, name: &str) {
        let (mark, back) = if self.tty {
            ("✗", "\r")
        } else {
            ("failed", "")
        };
        self.line(&format!("{back}[{step}/{STEPS}] {mark} {name}"));
    }
}
