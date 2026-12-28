//! `sw` as the window starts it.

use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread;

use sw_docs::v2::open::Window;
use sw_frame::window::{FromWindow, Page, TO_WINDOW};
use sw_frame::{ReadError, Reject, read_frame};
use zeroize::Zeroizing;

/// The release of this window. `sw` has to be of the same one.
pub const RELEASE: &str = env!("CARGO_PKG_VERSION");

/// Why a program is not started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Untrusted {
    /// It is not there.
    Missing,
    /// Somebody who is not root could have put it there or changed it.
    Open,
}

/// Whether a program is a file and no link, which `owner` owns and nobody else can write to. The window shows a person
/// what they approve, so a file that another program of theirs wrote must not make its pages (C9 4.1).
///
/// # Errors
/// [`Untrusted`].
pub fn trusted(program: &Path, owner: u32) -> Result<(), Untrusted> {
    let about = fs::symlink_metadata(program).map_err(|_| Untrusted::Missing)?;
    let closed = |mode: u32| mode & 0o022 == 0;
    if about.is_file() && about.uid() == owner && closed(about.mode()) {
        Ok(())
    } else {
        Err(Untrusted::Open)
    }
}

/// What `sw` says.
#[derive(Debug)]
pub enum Said {
    /// The next page.
    Page(Page),
    /// It ended. The flag says whether it ended as it should.
    Ended(bool),
}

/// `sw` as it runs.
#[derive(Debug)]
pub struct Sw {
    to: ChildStdin,
}

impl Sw {
    /// Starts `sw window`, and says who asks and with which link. Everything that it says goes to `tell`, from a thread
    /// of its own.
    ///
    /// # Errors
    /// It does not start, or the link is empty or too long.
    pub fn start(
        program: &Path,
        link: &str,
        tell: impl FnMut(Said) + Send + 'static,
    ) -> io::Result<Sw> {
        let window = Window {
            release: RELEASE.to_owned(),
        };
        let open = FromWindow::Open {
            window: window
                .to_bytes()
                .map_err(|_| io::Error::other("a release"))?,
            link: link.as_bytes().to_vec(),
        };
        let open = open.to_bytes().map_err(|_| io::Error::other("a link"))?;
        let mut child = Command::new(program)
            .arg("window")
            // With this `sw` would think that ssh-keygen started it (C8 5.2).
            .env_remove("SW_ASK")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let mut to = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("no input"))?;
        to.write_all(&open)?;
        to.flush()?;
        thread::spawn(move || listen(child, tell));
        Ok(Sw { to })
    }

    /// Sends what the person typed on a page.
    ///
    /// # Errors
    /// `sw` is gone, or it is too much.
    pub fn send(&mut self, page: u32, body: Zeroizing<Vec<u8>>) -> io::Result<()> {
        let mut form = FromWindow::Form {
            page,
            body: body.to_vec(),
        };
        let bytes = form.to_bytes().map(Zeroizing::new);
        if let FromWindow::Form { body, .. } = &mut form {
            zeroize::Zeroize::zeroize(body);
        }
        let bytes = bytes.map_err(|_| io::Error::other("a form"))?;
        self.to.write_all(&bytes)?;
        self.to.flush()
    }
}

/// The next page, or `None` when `sw` closed the pipe between two messages.
fn next(from: &mut ChildStdout) -> Result<Option<Page>, Reject> {
    match read_frame(from, &TO_WINDOW) {
        Ok(frame) => Page::read(frame).map(Some),
        Err(ReadError::Closed) => Ok(None),
        Err(ReadError::Refused(why)) => Err(why),
        Err(ReadError::Io(_)) => Err(Reject::BadFormat),
    }
}

fn listen(mut child: Child, mut tell: impl FnMut(Said)) {
    let whole = child.stdout.take().is_some_and(|mut from| {
        loop {
            match next(&mut from) {
                Ok(Some(page)) => tell(Said::Page(page)),
                Ok(None) => return true,
                Err(_) => return false,
            }
        }
    });
    if !whole {
        // What it says is not what this window understands. It is not listened to any longer.
        let _ = child.kill();
    }
    let well = child.wait().is_ok_and(|status| status.success());
    tell(Said::Ended(well && whole));
}

impl fmt::Display for Untrusted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Untrusted::Missing => "it is not there",
            Untrusted::Open => "somebody who is not root can change it",
        })
    }
}
