//! When the web process takes a queued file out of the outbox (contract C10 9.2): a work file when `view.db`
//! holds a receipt for it that came after it was queued, or when its intent ended more than 60 seconds ago; a
//! bundle also when the node would answer it as a duplicate; a read when its answer is in or after 60 seconds.
//! A damaged file is removed, and the item is queued again by whoever asked for it.

use std::io;

use sw_docs::{Intent, Read, Work, WorkKind};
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

fn over(layout: &Layout, view: &View, node: &str, name: &Name, now: u64) -> io::Result<bool> {
    let frame = match outbox::read(layout, node, name) {
        Ok(Some(frame)) => frame,
        Ok(None) => return Ok(false),
        // Damaged: it costs one item.
        Err(_) => return Ok(true),
    };
    let database = |e: sw_store::Error| io::Error::other(e.to_string());
    let Some(header) = frame.parts.first() else {
        return Ok(true);
    };
    match name.asks() {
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
                WorkKind::Intent => {
                    Ok(Intent::parse(item).is_ok_and(|i| i.expires.saturating_add(GRACE) < now))
                }
                WorkKind::Bundle => duplicate(layout, view, node, &digest),
            }
        }
        Asks::Read => {
            let Ok(read) = Read::parse(header) else {
                return Ok(true);
            };
            let logs = read.logs.then_some(read.id.as_str());
            Ok(view
                .read_answered(node, logs, name.queued)
                .map_err(database)?
                || now > name.queued.saturating_add(GRACE))
        }
    }
}
