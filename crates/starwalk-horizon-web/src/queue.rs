//! When the web process takes a queued file out of the outbox (contract C10 9.2): a work file when `view.db`
//! holds a receipt for it that came after it was queued, or when its intent ended more than 60 seconds ago; a
//! bundle also when the node would answer it as a duplicate; a read when its answer is in or after 60 seconds; a
//! click when its answer is in or after 120 seconds.
//! A damaged file is removed, and the item is queued again by whoever asked for it.
//!
//! What Horizon 0.1.0 queued has a header of version 1. It gets one of version 2, because a server that takes work
//! at all takes that one (C5 3).

use std::io;

use sw_docs::v2::approval::Approval;
use sw_docs::v2::wire::{Parts, Read, ReadKind, Work};
use sw_docs::{WorkKind, wire};
use sw_frame::Frame;
use sw_horizon::outbox::{self, Asks, Name};
use sw_horizon::{Layout, registry};
use sw_journal::position;
use sw_sig::sha256;
use sw_store::View;

/// How long past its end an intent's file stays, and a read without an answer.
const GRACE: u64 = 60;
/// Far more nodes than a Horizon holds: a bound on what one look reads.
const MOST_NODES: usize = 10_000;

/// Removes the files that have been answered or have ended, and gives how many.
///
/// # Errors
/// The file system or the database failed.
pub fn clean(layout: &Layout, view: &View, now: u64) -> io::Result<usize> {
    let mut removed = 0;
    for node in folders(&layout.outbox())? {
        for name in outbox::list(layout, &node)? {
            if over(layout, view, &node, &name, now)? {
                outbox::remove(layout, &node, &name)?;
                removed += 1;
            }
        }
    }
    Ok(removed)
}

/// Whether the node would answer this bundle as a duplicate, with no new receipt: it has one that
/// `find` gives (C10 4.2), since it was last added. What a machine of the same name did before that
/// says nothing about this one.
fn duplicate(layout: &Layout, view: &View, node: &str, digest: &[u8; 32]) -> io::Result<bool> {
    let registry::Lookup::Active(record) = registry::look(layout, node) else {
        return Ok(false);
    };
    let receipts = view
        .receipts_of_item(node, digest, record.changed)
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(receipts
        .iter()
        .any(|receipt| position::item(receipt).is_ok_and(|item| item == Some(*digest))))
}

fn folders(outbox: &std::path::Path) -> io::Result<Vec<String>> {
    let entries = match std::fs::read_dir(outbox) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut nodes = Vec::new();
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir()
            && let Ok(name) = entry.file_name().into_string()
            && registry::is_name(&name)
            && nodes.len() < MOST_NODES
        {
            nodes.push(name);
        }
    }
    Ok(nodes)
}

/// What a read waits for.
enum Awaited {
    /// The logs with its id.
    Logs(String),
    /// The facts with its id.
    Facts(String),
    /// The next report.
    Report,
    /// An answer that no table holds yet. The file goes after its time.
    Nothing,
}

/// Which answer a `READ` waits for. A server with 0.1.0 gets one of version 1 (C5 5).
fn awaited(header: &[u8]) -> Option<Awaited> {
    if let Ok(read) = Read::parse(header) {
        return Some(match read.kind {
            ReadKind::Logs => Awaited::Logs(read.id),
            ReadKind::Report | ReadKind::Look => Awaited::Report,
            ReadKind::Image => Awaited::Facts(read.id),
            ReadKind::Docker | ReadKind::Writes => Awaited::Nothing,
        });
    }
    let read = wire::Read::parse(header).ok()?;
    Some(if read.logs {
        Awaited::Logs(read.id)
    } else {
        Awaited::Report
    })
}

/// The frame with a header of version 2, when this one has a header of version 1. The item and its signatures stay as
/// they are.
fn brought_up(frame: &Frame) -> Option<Frame> {
    let (header, rest) = frame.parts.split_first()?;
    let old = wire::Work::parse(header).ok()?;
    let header = Work {
        kind: old.kind,
        id: old.id,
        digest: old.digest,
        parts: Parts {
            files: None,
            list: None,
            signatures: old.signatures,
        },
    };
    let mut parts = vec![header.to_bytes().ok()?];
    parts.extend_from_slice(rest);
    Some(Frame::new(frame.ftype, parts))
}

fn over(layout: &Layout, view: &View, node: &str, name: &Name, now: u64) -> io::Result<bool> {
    let mut frame = match outbox::read(layout, node, name) {
        Ok(Some(frame)) => frame,
        Ok(None) => return Ok(false),
        // Damaged: it costs one item.
        Err(_) => return Ok(true),
    };
    if name.asks == Asks::Work
        && let Some(new) = brought_up(&frame)
    {
        let bytes = new
            .to_bytes()
            .map_err(|why| io::Error::other(why.as_str()))?;
        outbox::rewrite(layout, node, name, &bytes)?;
        frame = new;
    }
    let database = |e: sw_store::Error| io::Error::other(e.to_string());
    let Some(header) = frame.parts.first() else {
        return Ok(true);
    };
    match name.asks {
        Asks::Work => {
            let (Ok(work), Some(item)) = (Work::parse(header), frame.parts.get(1)) else {
                return Ok(true);
            };
            let digest = sha256(item).map_err(|r| io::Error::other(r.code()))?;
            let reference = (work.kind == WorkKind::Intent).then_some(work.id.as_str());
            if view
                .answered(node, reference, &digest, name.queued)
                .map_err(database)?
            {
                return Ok(true);
            }
            match work.kind {
                WorkKind::Intent => Ok(
                    Approval::parse(item).is_ok_and(|it| it.expires.saturating_add(GRACE) < now)
                ),
                WorkKind::Bundle => duplicate(layout, view, node, &digest),
            }
        }
        Asks::Read => {
            let answered = match awaited(header) {
                None => true,
                Some(Awaited::Nothing) => false,
                Some(Awaited::Logs(id)) => view
                    .read_answered(node, Some(&id), name.queued)
                    .map_err(database)?,
                Some(Awaited::Facts(id)) => view.facts(node, &id).map_err(database)?.is_some(),
                Some(Awaited::Report) => view
                    .read_answered(node, None, name.queued)
                    .map_err(database)?,
            };
            Ok(answered || now > name.queued.saturating_add(GRACE))
        }
        Asks::Click => Ok(now > name.queued.saturating_add(outbox::CLICK_LIFE)
            || view.answer(node, &name.id).map_err(database)?.is_some()),
    }
}
