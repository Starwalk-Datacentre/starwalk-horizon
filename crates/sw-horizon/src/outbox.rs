//! The outbox (contract C10 9.2): `outbox/<node>/<queued>-<id>.work` or `.read`, each a C5 frame from Horizon.
//! The web process writes and removes. The agent listener reads and sends.

use std::io;
use std::path::PathBuf;

use sw_frame::{Frame, Kind, Reject};
use sw_text::Scalar;

use crate::Layout;
use crate::files;

/// The most files queued for one node (C10 9.2).
pub const MOST_FILES: usize = 1000;
/// The longest file: a `WORK` frame at its limit, and its header.
pub const MOST_FILE: u64 = 262_144 + 64;

/// What an outbox file asks of a node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Asks {
    /// A `WORK`.
    Work,
    /// A `READ`.
    Read,
}

impl Asks {
    /// The ending of the file name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Asks::Work => "work",
            Asks::Read => "read",
        }
    }

    const fn kind(self) -> Kind {
        match self {
            Asks::Work => Kind::Work,
            Asks::Read => Kind::Read,
        }
    }
}

/// The name of an outbox file.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name {
    /// When it was queued, in seconds.
    pub queued: u64,
    /// The intent's id, or Horizon's own for a bundle or a read.
    pub id: String,
    /// The ending: `work` or `read`.
    pub ending: &'static str,
}

impl Name {
    /// The name as a file name.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{:011}-{}.{}", self.queued, self.id, self.ending)
    }

    /// Reads a file name, or `None` for any other.
    #[must_use]
    pub fn parse(name: &str) -> Option<Name> {
        let (stem, ending) = name.rsplit_once('.')?;
        let ending = match ending {
            "work" => "work",
            "read" => "read",
            _ => return None,
        };
        let (queued, id) = stem.split_once('-')?;
        if queued.len() != 11 || !queued.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Scalar::Id.parse(id).ok()?;
        Some(Name {
            queued: queued.parse().ok()?,
            id: id.to_owned(),
            ending,
        })
    }

    /// What the file asks.
    #[must_use]
    pub fn asks(&self) -> Asks {
        if self.ending == "work" {
            Asks::Work
        } else {
            Asks::Read
        }
    }
}

fn folder(layout: &Layout, node: &str) -> io::Result<PathBuf> {
    if !crate::registry::is_name(node) {
        return Err(io::Error::other("not a node's name"));
    }
    Ok(layout.outbox().join(node))
}

/// Queues a frame for a node, and gives the name of the file. `false` when the node already has
/// [`MOST_FILES`] files, and the proposal waits.
///
/// # Errors
/// The name is not a node's, the id is not an id, the frame is not one of its kind, or the file system failed.
pub fn queue(
    layout: &Layout,
    node: &str,
    id: &str,
    asks: Asks,
    frame: &[u8],
    now: u64,
) -> io::Result<Option<Name>> {
    check_frame(asks, frame).map_err(|why| io::Error::other(why.as_str()))?;
    let folder = folder(layout, node)?;
    files::make_dir(&folder, 0o750)?;
    if files::names(&folder, MOST_FILES)?.len() >= MOST_FILES {
        return Ok(None);
    }
    let name = Name {
        queued: now,
        id: id.to_owned(),
        ending: asks.as_str(),
    };
    if Name::parse(&name.file_name()).is_none() {
        return Err(io::Error::other("not an id"));
    }
    // The same id queued twice in one second is one item: the second is the first.
    let _ = files::put_new(&folder.join(name.file_name()), frame)?;
    Ok(Some(name))
}

/// The files queued for a node, in name order. Other names are passed over.
///
/// # Errors
/// The file system failed.
pub fn list(layout: &Layout, node: &str) -> io::Result<Vec<Name>> {
    let folder = folder(layout, node)?;
    Ok(files::names(&folder, MOST_FILES)?
        .iter()
        .filter_map(|n| Name::parse(n))
        .collect())
}

/// The frame of a queued file, checked as a C5 frame from Horizon: its type, parts and limit.
///
/// # Errors
/// The file system failed, or the file is not such a frame.
pub fn read(layout: &Layout, node: &str, name: &Name) -> io::Result<Option<Frame>> {
    let path = folder(layout, node)?.join(name.file_name());
    let Some(bytes) = sw_files::read(&path, MOST_FILE)? else {
        return Ok(None);
    };
    check_frame(name.asks(), &bytes)
        .map(Some)
        .map_err(|why| io::Error::other(why.as_str()))
}

/// A frame of the outbox: a `WORK` or a `READ` from Horizon within its limits, of the kind its name says.
///
/// # Errors
/// [`Reject`] for anything else.
pub fn check_frame(asks: Asks, bytes: &[u8]) -> Result<Frame, Reject> {
    let frame = sw_frame::parse(bytes, &sw_frame::from_horizon())?;
    if frame.ftype != asks.kind().byte() {
        return Err(Reject::BadFormat);
    }
    Ok(frame)
}

/// Removes a queued file. One that is gone already is no error.
///
/// # Errors
/// The file system failed.
pub fn remove(layout: &Layout, node: &str, name: &Name) -> io::Result<()> {
    let path = folder(layout, node)?.join(name.file_name());
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}
