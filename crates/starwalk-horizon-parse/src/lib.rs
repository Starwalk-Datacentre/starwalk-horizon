//! The parse process: `starwalk-horizon-parse` (contract C10 9.1).
//!
//! It takes the frames that the agent listener stored, in the order they came, and for each one checks the
//! signature again with the node's pinned key, because the file passed through a folder that two programs
//! write. Then it parses the documents, writes `view.db` and removes the file. A file that fails a check is
//! moved to `bad/` and the reason is logged. When the database or the disk fails it stops and leaves the file,
//! so that nothing that was confirmed to a node is lost.

use std::collections::HashSet;

use sw_docs::{Logs, Receipt, Report};
use sw_horizon::inbox::{self, Carries, Name};
use sw_horizon::{Layout, files, registry};
use sw_sig::{Namespace, Require, verify};
use sw_store::{Put, ReceiptRow, View};
use sw_text::Refusal;

/// What one run did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Done {
    /// Files read into `view.db` and removed.
    pub stored: usize,
    /// Files moved to `bad/`.
    pub set_aside: usize,
    /// Files left where they are, for a later run.
    pub left: usize,
}

/// What became of one file.
enum Outcome {
    Stored,
    /// It failed a check, and the reason.
    Bad(String),
    /// Something on this host is wrong with it, and it is left for later.
    Leave(String),
    /// It is gone already.
    Gone,
}

/// Reads every file of the inbox, also those that arrive while it works, until none is left to try.
///
/// # Errors
/// The database or the disk failed. The file that was being read is left in place.
pub fn run(layout: &Layout, log: fn(&str)) -> Result<Done, String> {
    let mut view = View::open(&layout.view_db()).map_err(|e| e.to_string())?;
    let folder = layout.inbox();
    let mut done = Done::default();
    let mut left = HashSet::new();
    loop {
        let names: Vec<String> = files::names(&folder, inbox::MOST_FILES)
            .map_err(|e| format!("the inbox: {e}"))?
            .into_iter()
            .filter(|n| !left.contains(n))
            .collect();
        if names.is_empty() {
            done.left = left.len();
            return Ok(done);
        }
        for name in names {
            match one(&mut view, layout, &name)? {
                Outcome::Stored => {
                    std::fs::remove_file(folder.join(&name))
                        .map_err(|e| format!("cannot remove {name}: {e}"))?;
                    done.stored += 1;
                }
                Outcome::Bad(why) => {
                    log(&format!("{name}: {why}"));
                    inbox::set_aside(&folder, &name)
                        .map_err(|e| format!("cannot set aside {name}: {e}"))?;
                    done.set_aside += 1;
                }
                Outcome::Leave(why) => {
                    log(&format!("{name} is left: {why}"));
                    left.insert(name);
                }
                Outcome::Gone => {}
            }
        }
    }
}

fn one(view: &mut View, layout: &Layout, file: &str) -> Result<Outcome, String> {
    let Some(name) = Name::parse(file) else {
        return Ok(Outcome::Bad("not the name of an inbox file".to_owned()));
    };
    let bytes = match sw_files::read(&layout.inbox().join(file), inbox::MOST_FILE) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(Outcome::Gone),
        Err(why) => return Ok(Outcome::Bad(why.to_string())),
    };
    let (carries, frame) = match inbox::read_file(&bytes) {
        Ok(read) => read,
        Err(why) => return Ok(Outcome::Bad(why.as_str().to_owned())),
    };
    if carries != name.carries {
        return Ok(Outcome::Bad("its name says another kind".to_owned()));
    }
    let record = match registry::look(layout, &name.node) {
        registry::Lookup::Active(record) | registry::Lookup::Revoked(record) => record,
        registry::Lookup::Missing => return Ok(Outcome::Bad("no such node".to_owned())),
        registry::Lookup::Damaged(why) => {
            return Ok(Outcome::Leave(format!(
                "the record of {}: {why}",
                name.node
            )));
        }
    };
    let (Some(document), Some(signature)) = (frame.parts.first(), frame.parts.get(1)) else {
        return Ok(Outcome::Bad("too few parts".to_owned()));
    };
    if let Err(refusal) = verify(
        signature,
        document,
        Namespace::Report,
        &[record.report_key.blob()],
        Require::Software,
    ) {
        return Ok(Outcome::Bad(refusal.code().to_owned()));
    }
    let node = name.node.as_str();
    let other = || Outcome::Bad("it names another node".to_owned());
    let refused = |refusal: Refusal| Outcome::Bad(refusal.code().to_owned());
    let database = |why: sw_store::Error| why.to_string();
    Ok(match carries {
        Carries::Report => match Report::parse(document) {
            Ok(report) if report.node != node => other(),
            Ok(report) => {
                view.put_report(
                    node,
                    report.epoch,
                    report.seq,
                    name.arrival,
                    document,
                    signature,
                )
                .map_err(database)?;
                Outcome::Stored
            }
            Err(refusal) => refused(refusal),
        },
        Carries::Receipt => match Receipt::parse(document) {
            Ok(receipt) if receipt.node != node => other(),
            Ok(receipt) => {
                let row = ReceiptRow {
                    node,
                    epoch: receipt.epoch,
                    rseq: receipt.rseq,
                    received: name.arrival,
                    kind: receipt.kind.as_str(),
                    reference: receipt.reference.as_deref(),
                    app: receipt.app.as_deref(),
                    item: &receipt.digest,
                    document,
                    signature,
                };
                match view.put_receipt(&row).map_err(database)? {
                    Put::Stored | Put::Held => Outcome::Stored,
                    Put::Conflict => {
                        Outcome::Bad("another receipt has its place in the chain".to_owned())
                    }
                }
            }
            Err(refusal) => refused(refusal),
        },
        Carries::Logs => match Logs::parse(document) {
            Ok(header) if header.node != node => other(),
            Ok(header) => {
                let body = frame.parts.get(2).map(Vec::as_slice).unwrap_or_default();
                match sw_journal::logs::check(&header, body) {
                    Ok(()) => {
                        view.put_logs(
                            node,
                            &header.app,
                            &header.id,
                            name.arrival,
                            document,
                            signature,
                            body,
                        )
                        .map_err(database)?;
                        Outcome::Stored
                    }
                    Err(refusal) => refused(refusal),
                }
            }
            Err(refusal) => refused(refusal),
        },
    })
}
