//! The inbox (contract C10 9.1): the frames from nodes that the agent listener has verified, waiting for the
//! parse process. The listener makes a file and the parse process removes it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use sw_frame::{Frame, Kind, Reject};

use crate::files;

/// The most files the inbox holds (C10 9.1).
pub const MOST_FILES: usize = 20_000;
/// The most bytes the inbox holds.
pub const MOST_BYTES: u64 = 1024 * 1024 * 1024;
/// The longest file: the largest frame from a node, which is a report's, and its header.
pub const MOST_FILE: u64 = 1_114_112 + 64;
/// How long a file that failed a check is kept.
pub const BAD_KEPT: Duration = Duration::from_secs(7 * 86_400);

/// What an inbox file carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carries {
    /// A `REPORT`.
    Report,
    /// A `RECEIPT`.
    Receipt,
    /// A `LOGS`.
    Logs,
    /// A `FACTS`, from a server that speaks version 2.
    Facts,
    /// The `WORKACK` to a click. It has no signature: the connection it came on authenticates it.
    Answer,
}

const ALL: [Carries; 5] = [
    Carries::Report,
    Carries::Receipt,
    Carries::Logs,
    Carries::Facts,
    Carries::Answer,
];

impl Carries {
    /// The word in the file name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Carries::Report => "report",
            Carries::Receipt => "receipt",
            Carries::Logs => "logs",
            Carries::Facts => "facts",
            Carries::Answer => "answer",
        }
    }

    /// The frame type it was.
    #[must_use]
    pub const fn kind(self) -> Kind {
        match self {
            Carries::Report => Kind::Report,
            Carries::Receipt => Kind::Receipt,
            Carries::Logs => Kind::Logs,
            Carries::Facts => Kind::Facts,
            Carries::Answer => Kind::WorkAck,
        }
    }

    fn of_word(word: &str) -> Option<Carries> {
        ALL.into_iter().find(|c| c.as_str() == word)
    }

    fn of_byte(byte: u8) -> Option<Carries> {
        ALL.into_iter().find(|c| c.kind().byte() == byte)
    }
}

/// The name of an inbox file: `<arrival>-<n>-<kind>-<node>`, so that names sort in the order of arrival.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    /// The arrival time, in seconds.
    pub arrival: u64,
    /// Which of the files of that second.
    pub n: u32,
    /// What it carries.
    pub carries: Carries,
    /// The node it came from.
    pub node: String,
}

impl Name {
    /// The name as a file name.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!(
            "{:011}-{:06}-{}-{}",
            self.arrival,
            self.n,
            self.carries.as_str(),
            self.node
        )
    }

    /// Reads a file name, or `None` for any other.
    #[must_use]
    pub fn parse(name: &str) -> Option<Name> {
        let mut parts = name.splitn(4, '-');
        let digits = |text: &str, count: usize| -> Option<u64> {
            (text.len() == count && text.bytes().all(|b| b.is_ascii_digit()))
                .then(|| text.parse().ok())
                .flatten()
        };
        let arrival = digits(parts.next()?, 11)?;
        let n = u32::try_from(digits(parts.next()?, 6)?).ok()?;
        let carries = Carries::of_word(parts.next()?)?;
        let node = parts.next()?;
        crate::registry::is_name(node).then(|| Name {
            arrival,
            n,
            carries,
            node: node.to_owned(),
        })
    }
}

/// Reads an inbox file: the C5 frame from a node as it was verified.
///
/// # Errors
/// [`Reject`] for anything that is not one frame of a kind that [`Carries`] has, from a node, within its limits. The
/// limits are those of version 2, and what a server of version 1 sends is inside them.
pub fn read_file(bytes: &[u8]) -> Result<(Carries, Frame), Reject> {
    let frame = sw_frame::parse(bytes, &sw_frame::v2::from_node())?;
    let carries = Carries::of_byte(frame.ftype).ok_or(Reject::BadFormat)?;
    Ok((carries, frame))
}

/// Why a frame was not stored.
#[derive(Debug)]
pub enum Refused {
    /// The inbox is at its cap. The node keeps its receipts and sends them again.
    Full,
    /// The file system failed.
    Failed(io::Error),
}

#[derive(Debug)]
struct Counted {
    files: usize,
    bytes: u64,
    at: Instant,
    next: (u64, u32),
}

/// The listener's side of the inbox. It counts what is there, at most once a second, and adds what it writes.
#[derive(Debug)]
pub struct Writer {
    folder: PathBuf,
    counted: Mutex<Option<Counted>>,
    most: (usize, u64),
}

impl Writer {
    /// A writer of this folder, with the caps of C10 9.1.
    #[must_use]
    pub fn new(folder: PathBuf) -> Writer {
        Writer::with_caps(folder, MOST_FILES, MOST_BYTES)
    }

    /// As [`Writer::new`], with caps of its own, for tests.
    #[must_use]
    pub fn with_caps(folder: PathBuf, files: usize, bytes: u64) -> Writer {
        Writer {
            folder,
            counted: Mutex::new(None),
            most: (files, bytes),
        }
    }

    /// Stores a verified frame under a new name, and returns the name.
    ///
    /// # Errors
    /// [`Refused::Full`] at a cap, and [`Refused::Failed`] when the file system failed.
    pub fn store(
        &self,
        carries: Carries,
        node: &str,
        frame: &[u8],
        now: u64,
    ) -> Result<String, Refused> {
        let mut counted = self
            .counted
            .lock()
            .map_err(|_| Refused::Failed(io::Error::other("the inbox count was lost")))?;
        let fresh = counted
            .as_ref()
            .is_none_or(|c| c.at.elapsed() >= Duration::from_secs(1));
        if fresh {
            let (files, bytes) = measure(&self.folder).map_err(Refused::Failed)?;
            let next = counted.as_ref().map_or((0, 0), |c| c.next);
            *counted = Some(Counted {
                files,
                bytes,
                at: Instant::now(),
                next,
            });
        }
        let Some(count) = counted.as_mut() else {
            return Err(Refused::Failed(io::Error::other("no count")));
        };
        let size = u64::try_from(frame.len()).unwrap_or(u64::MAX);
        if count.files >= self.most.0 || count.bytes.saturating_add(size) > self.most.1 {
            return Err(Refused::Full);
        }
        let mut n = if count.next.0 == now { count.next.1 } else { 0 };
        loop {
            let name = Name {
                arrival: now,
                n,
                carries,
                node: node.to_owned(),
            };
            let file = name.file_name();
            if files::put_new(&self.folder.join(&file), frame).map_err(Refused::Failed)? {
                count.files += 1;
                count.bytes = count.bytes.saturating_add(size);
                count.next = (now, n.saturating_add(1));
                return Ok(file);
            }
            n = n
                .checked_add(1)
                .filter(|n| *n < 1_000_000)
                .ok_or(Refused::Full)?;
        }
    }
}

/// The number of files and bytes in the inbox, without `bad/`.
fn measure(folder: &Path) -> io::Result<(usize, u64)> {
    let entries = match fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(error) => return Err(error),
    };
    let (mut files, mut bytes) = (0usize, 0u64);
    for entry in entries {
        // A file that the parse process removed meanwhile is gone, and that is no error.
        let Ok(meta) = entry?.metadata() else {
            continue;
        };
        if meta.is_file() {
            files += 1;
            bytes = bytes.saturating_add(meta.len());
        }
    }
    Ok((files, bytes))
}

/// Moves a file that failed a check into `bad/`.
///
/// # Errors
/// The file system failed.
pub fn set_aside(folder: &Path, name: &str) -> io::Result<()> {
    let bad = folder.join("bad");
    files::make_dir(&bad, 0o770)?;
    fs::rename(folder.join(name), bad.join(name))
}

/// Removes the files of `bad/` that are older than [`BAD_KEPT`]. The listener does this (C10 9).
///
/// # Errors
/// The file system failed.
pub fn clean_bad(folder: &Path, now: SystemTime) -> io::Result<()> {
    let bad = folder.join("bad");
    for name in files::names(&bad, MOST_FILES)? {
        let path = bad.join(&name);
        let old = fs::symlink_metadata(&path)
            .and_then(|m| m.modified())
            .is_ok_and(|at| now.duration_since(at).is_ok_and(|age| age > BAD_KEPT));
        if old {
            fs::remove_file(path)?;
        }
    }
    Ok(())
}
