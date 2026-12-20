//! The receipts that no `STORED` covers yet (C10 7): one file `queue/<epoch>-<rseq>` for each,
//! holding its frame, and `agent.state`, the last `STORED` given. The queue is a cache: what is
//! missing or damaged is asked of the helper again.

use std::io;
use std::path::PathBuf;

use sw_docs::Stored;
use sw_files::Owner;
use sw_journal::journal;

/// A receipt's place: its epoch and number.
pub type Place = (u32, u32);

/// The most bytes in a queued record: a `RECEIPT` frame.
const MAX_RECORD: u64 = 20_480 + 10;

/// The queue and the stored position.
#[derive(Clone, Debug)]
pub struct Queue {
    folder: PathBuf,
    state: PathBuf,
}

impl Queue {
    /// The queue in the agent's folder.
    ///
    /// # Errors
    /// The folder could not be made.
    pub fn open(agent_dir: &std::path::Path) -> io::Result<Queue> {
        let folder = agent_dir.join("queue");
        std::fs::create_dir_all(&folder)?;
        Ok(Queue {
            folder,
            state: agent_dir.join("agent.state"),
        })
    }

    /// The last `STORED`, or 0 and 0 when there is none or it cannot be read.
    #[must_use]
    pub fn stored(&self) -> Place {
        sw_files::read(&self.state, 4096)
            .ok()
            .flatten()
            .and_then(|bytes| Stored::parse(&bytes).ok())
            .map_or((0, 0), |s| (s.epoch, s.rseq))
    }

    /// Keeps a `STORED` and drops what it covers.
    ///
    /// # Errors
    /// The file system failed.
    pub fn set_stored(&self, place: Place) -> io::Result<()> {
        let (epoch, rseq) = place;
        let bytes = Stored { epoch, rseq }
            .to_bytes()
            .map_err(io::Error::other)?;
        sw_files::replace(&self.state, None, &bytes, 0o600, Owner::current())?;
        for queued in self.places()? {
            if queued <= place {
                std::fs::remove_file(self.path(queued))?;
            }
        }
        Ok(())
    }

    fn path(&self, (epoch, rseq): Place) -> PathBuf {
        self.folder.join(format!("{epoch}-{rseq}"))
    }

    /// The places held, in order.
    ///
    /// # Errors
    /// The folder could not be read.
    pub fn places(&self) -> io::Result<Vec<Place>> {
        let mut places = Vec::new();
        for entry in std::fs::read_dir(&self.folder)? {
            let name = entry?.file_name();
            let place = name.to_str().and_then(|name| {
                let (epoch, rseq) = name.split_once('-')?;
                Some((epoch.parse().ok()?, rseq.parse().ok()?))
            });
            places.extend(place);
        }
        places.sort_unstable();
        Ok(places)
    }

    /// Keeps a receipt and its signature at its place.
    ///
    /// # Errors
    /// The record could not be made or written.
    pub fn add(&self, place: Place, receipt: &[u8], signature: &[u8]) -> io::Result<()> {
        let record = journal::record(receipt, signature).map_err(io::Error::other)?;
        sw_files::replace(&self.path(place), None, &record, 0o600, Owner::current())
    }

    /// The receipt and signature at a place. A damaged file is deleted, to be asked for again.
    ///
    /// # Errors
    /// The file system failed.
    pub fn get(&self, place: Place) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
        let path = self.path(place);
        let bytes = match sw_files::read(&path, MAX_RECORD) {
            Ok(bytes) => bytes,
            Err(_) => {
                std::fs::remove_file(&path)?;
                return Ok(None);
            }
        };
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        let parts = sw_frame::parse(&bytes, &journal::TABLE)
            .ok()
            .and_then(|frame| <[Vec<u8>; 2]>::try_from(frame.parts).ok());
        match parts {
            Some([receipt, signature]) => Ok(Some((receipt, signature))),
            None => {
                std::fs::remove_file(&path)?;
                Ok(None)
            }
        }
    }

    /// The last place reached from `stored` with none missing, which is where to ask the helper
    /// from. A damaged file is deleted on the way, and so is asked for again.
    ///
    /// # Errors
    /// The folder could not be read.
    pub fn unbroken(&self, stored: Place) -> io::Result<Place> {
        let mut last = stored;
        for place in self.places()? {
            if place <= last {
                continue;
            }
            let next = place.0 == last.0 && place.1 == last.1.saturating_add(1);
            let first = place.0 > last.0 && place.1 == 1;
            if !(next || first) || self.get(place)?.is_none() {
                break;
            }
            last = place;
        }
        Ok(last)
    }
}
