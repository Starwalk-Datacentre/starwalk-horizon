//! The journal on disk (C10 6.2): what the readers see of it, and the one place that appends to it.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use sw_docs::Receipt;
use sw_journal::journal::{self, Entry, Index, Next, Unreadable};
use sw_journal::position;
use sw_policy::v2::state::Ended;
use sw_sig::sha256;

use crate::disk;
use crate::layout::Layout;

/// The journal as the readers see it: the index, and the file they read records from.
#[derive(Debug)]
pub struct JournalView {
    path: PathBuf,
    index: RwLock<Index>,
}

/// A receipt and its signature.
pub type Pair = (Vec<u8>, Vec<u8>);

impl JournalView {
    fn record(&self, entry: &Entry) -> io::Result<Pair> {
        let mut file = disk::open(&self.path)?.ok_or_else(|| io::Error::other("no journal"))?;
        file.seek(SeekFrom::Start(entry.offset))?;
        let mut bytes = vec![0; usize::try_from(entry.length).map_err(io::Error::other)?];
        file.read_exact(&mut bytes)?;
        let frame = sw_frame::parse(&bytes, &journal::TABLE)
            .map_err(|_| io::Error::other("a damaged record"))?;
        match <[Vec<u8>; 2]>::try_from(frame.parts) {
            Ok([receipt, signature]) => Ok((receipt, signature)),
            Err(_) => Err(io::Error::other("a damaged record")),
        }
    }

    /// The receipt of the item with this digest.
    ///
    /// # Errors
    /// The journal could not be read.
    pub fn find(&self, digest: &[u8; 32]) -> io::Result<Option<Pair>> {
        let entry = self
            .index
            .read()
            .map_err(|_| io::Error::other("lock"))?
            .find(digest)
            .copied();
        entry.map(|e| self.record(&e)).transpose()
    }

    /// The newest epoch and number, 0 and 0 if there is none, and up to 15 receipts after the
    /// position given (C10 4.2).
    ///
    /// # Errors
    /// The journal could not be read.
    pub fn after(&self, epoch: u32, rseq: u32) -> io::Result<(u32, u32, Vec<Pair>)> {
        let (last, entries) = {
            let index = self.index.read().map_err(|_| io::Error::other("lock"))?;
            (index.last().copied(), index.after(epoch, rseq).to_vec())
        };
        let pairs = entries
            .iter()
            .map(|e| self.record(e))
            .collect::<io::Result<Vec<Pair>>>()?;
        let (epoch, rseq) = last.map_or((0, 0), |e| (e.epoch, e.rseq));
        Ok((epoch, rseq, pairs))
    }

    /// How each action of 0.1.0 ended, by the `ref` of its receipt, in every epoch. Refusals are left out: a refused
    /// second delivery of an item carries the same `ref` and is not what the action ended with (C10 6.4).
    ///
    /// # Errors
    /// The journal could not be read.
    pub fn endings(&self) -> io::Result<HashMap<String, Ended>> {
        let entries = self
            .index
            .read()
            .map_err(|_| io::Error::other("lock"))?
            .entries()
            .to_vec();
        let mut found = HashMap::new();
        for entry in entries {
            let (receipt, _) = self.record(&entry)?;
            if let Ok(receipt) = Receipt::parse(&receipt)
                && receipt.result != "refused"
                && let Some(reference) = receipt.reference
            {
                let ended = Ended {
                    applied: receipt.result == "applied",
                    time: receipt.time,
                };
                found.insert(reference, ended);
            }
        }
        Ok(found)
    }

    /// Shows the receipts, the newest first, until `more` says that it has seen enough.
    pub(crate) fn newest_first(&self, mut more: impl FnMut(&[u8]) -> bool) -> io::Result<()> {
        let index = self.index.read().map_err(|_| io::Error::other("lock"))?;
        let entries = index.entries().to_vec();
        drop(index);
        for entry in entries.iter().rev() {
            if !more(&self.record(entry)?.0) {
                break;
            }
        }
        Ok(())
    }

    /// The newest receipt.
    #[must_use]
    pub fn last(&self) -> Option<Entry> {
        self.index.read().ok().and_then(|i| i.last().copied())
    }
}

/// The journal, open to append. Only the writer has it.
pub(crate) struct Chain {
    /// What the readers share.
    pub(crate) view: Arc<JournalView>,
    file: File,
    len: u64,
}

impl Chain {
    /// Reads the journal and opens it to append. The second value says that it was lost, or never there.
    ///
    /// # Errors
    /// The file system failed.
    pub(crate) fn open(layout: &Layout, log: fn(&str)) -> io::Result<(Chain, bool)> {
        let (file, entries, len, lost) = open_journal(layout, log)?;
        let view = Arc::new(JournalView {
            path: layout.journal(),
            index: RwLock::new(Index::new(entries)),
        });
        Ok((Chain { view, file, len }, lost))
    }

    /// Where the next receipt of an epoch goes.
    pub(crate) fn next(&self, epoch: u32) -> Result<Next, &'static str> {
        let index = self.view.index.read().map_err(|_| "internal")?;
        Ok(index.next(epoch))
    }

    /// The number of a new epoch (C10 6.3), above the journal's last one and the state's.
    pub(crate) fn new_epoch(&self, now: u64, state: Option<u32>) -> u32 {
        journal::new_epoch(now, self.view.last().map(|e| e.epoch).max(state))
    }

    /// Appends a signed receipt and flushes it.
    pub(crate) fn append(
        &mut self,
        next: &Next,
        receipt: &[u8],
        signature: &[u8],
        log: fn(&str),
    ) -> Result<(), &'static str> {
        let record = journal::record(receipt, signature).map_err(|why| {
            log(&format!("a receipt does not fit a record: {why}"));
            "internal"
        })?;
        let written = self
            .file
            .write_all(&record)
            .and_then(|()| self.file.sync_data());
        if let Err(error) = written {
            // Half a record would spoil every one after it.
            let _ = self.file.set_len(self.len);
            log(&format!("cannot append to the journal: {error}"));
            return Err("internal");
        }
        let length = u32::try_from(record.len()).map_err(|_| "internal")?;
        let entry = Entry {
            epoch: next.epoch,
            rseq: next.rseq,
            digest: sha256(receipt).map_err(|_| "internal")?,
            // One rule for what answers for an item, here and when the journal is read.
            item: position::item(receipt).map_err(|_| "internal")?,
            offset: self.len,
            length,
        };
        self.len += u64::from(length);
        self.view.index.write().map_err(|_| "internal")?.push(entry);
        Ok(())
    }
}

/// Opens the journal to append, after reading it. A torn end is cut off, and a damaged file is
/// put aside, never used in part. The last value says that the journal was lost.
fn open_journal(layout: &Layout, log: fn(&str)) -> io::Result<(File, Vec<Entry>, u64, bool)> {
    let path = layout.journal();
    let mut entries = Vec::new();
    let mut length = 0;
    let mut lost = true;
    if let Some(file) = disk::open(&path)? {
        match journal::scan(BufReader::new(file)) {
            Ok(found) => {
                if found.torn {
                    log("the journal ended in the middle of a record, which is cut off");
                    OpenOptions::new()
                        .write(true)
                        .open(&path)?
                        .set_len(found.kept)?;
                }
                lost = found.entries.is_empty();
                length = found.kept;
                entries = found.entries;
            }
            Err(Unreadable::Damaged(damage)) => {
                log(&format!(
                    "the journal is damaged ({damage}) and is put aside"
                ));
                disk::rename(&path, &layout.state_dir.join("journal.damaged"))?;
            }
            Err(Unreadable::Io(error)) => return Err(error),
        }
    }
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(&path)?;
    disk::set_owner(&file, layout.root)?;
    Ok((file, entries, length, lost))
}
