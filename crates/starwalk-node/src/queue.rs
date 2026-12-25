//! The receipts that no `STORED` covers yet (C10 7): one file `queue/<epoch>-<rseq>` for each,
//! holding its frame, and `agent.state`, the last `STORED` given. The queue is a cache: what is
//! missing or damaged is asked of the helper again.

use std::io;
use std::path::PathBuf;

use sw_docs::Stored;
use sw_files::Owner;
use sw_journal::journal;
use sw_sig::claimed_key;

/// A receipt's place: its epoch and number.
pub type Place = (u32, u32);

/// The most bytes in a queued record: a `RECEIPT` frame of version 2 of the protocol, whose receipts are the larger.
const MAX_RECORD: u64 = 73_728 + 10;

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

    /// Deletes what an earlier report key signed than the newest receipt held, and gives the
    /// places deleted (C5 7). The node was added again and Horizon holds only the new key, so those
    /// can never be stored, and three refusals would shut the node out. The journal keeps them.
    ///
    /// # Errors
    /// The file system failed.
    pub fn drop_outlived(&self) -> io::Result<Vec<Place>> {
        let places = self.places()?;
        let (Some(&(oldest, _)), Some(&newest)) = (places.first(), places.last()) else {
            return Ok(Vec::new());
        };
        // One key signs a whole epoch (C6 3).
        if oldest == newest.0 {
            return Ok(Vec::new());
        }
        let Some(key) = self
            .get(newest)?
            .and_then(|(_, signature)| claimed_key(&signature))
        else {
            return Ok(Vec::new());
        };
        let mut dropped = Vec::new();
        for place in places.into_iter().filter(|place| place.0 < newest.0) {
            let Some((_, signature)) = self.get(place)? else {
                continue;
            };
            if claimed_key(&signature).as_ref() != Some(&key) {
                std::fs::remove_file(self.path(place))?;
                dropped.push(place);
            }
        }
        Ok(dropped)
    }

    /// The last place reached from `stored` with none missing, which is where to ask the helper
    /// from.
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
            if !(next || first) {
                break;
            }
            last = place;
        }
        Ok(last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sw_sig::Namespace;
    use sw_testkit::TestKey;

    fn keep(queue: &Queue, place: Place, seed: u8) {
        let receipt = b"a receipt\n";
        let signature = TestKey::new(seed)
            .unwrap()
            .sign_hardware(Namespace::Report, receipt, 0x01, 1)
            .unwrap();
        queue.add(place, receipt, &signature).unwrap();
    }

    /// The largest receipt of C6 5 is kept and given back.
    #[test]
    fn the_largest_receipt_is_kept() {
        let folder = std::env::temp_dir().join(format!("swl{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let queue = Queue::open(&folder).unwrap();
        let (receipt, signature) = (vec![b'x'; 65_536], vec![b'y'; 8192]);
        queue.add((10, 1), &receipt, &signature).unwrap();
        assert_eq!(queue.get((10, 1)).unwrap(), Some((receipt, signature)));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn only_what_an_earlier_key_signed_is_dropped() {
        let folder = std::env::temp_dir().join(format!("swq{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let queue = Queue::open(&folder).unwrap();
        // A lost journal starts a new epoch under the same key: everything still goes.
        keep(&queue, (10, 5), 1);
        keep(&queue, (20, 1), 1);
        assert_eq!(queue.drop_outlived().unwrap(), []);
        // Added again: a new key, and what the old one signed cannot be checked any more.
        keep(&queue, (30, 1), 2);
        keep(&queue, (30, 2), 2);
        assert_eq!(queue.drop_outlived().unwrap(), [(10, 5), (20, 1)]);
        assert_eq!(queue.places().unwrap(), [(30, 1), (30, 2)]);
        assert_eq!(queue.drop_outlived().unwrap(), []);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
