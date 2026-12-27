//! What a server knows of the updates that its apps take by themselves at night (contracts C2 9.5 and C10 5).

use std::io;
use std::ops::Range;

use sw_docs::v2::click::Target;
use sw_docs::v2::receipt::{Kind, Receipt};

use crate::chain::JournalView;

/// The hours of the day, where the server stands, in which such an update may begin.
pub(crate) const HOURS: Range<u32> = 2..5;

/// A failure ends the night for this long. No night is longer, and the next one begins later than this.
const OVER: u64 = 12 * 3600;

/// How far back the journal is read for the failure of the last night.
const BACK: u64 = 36 * 3600;

/// The last update that an app took by itself and that failed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Failed {
    app: String,
    at: u64,
}

/// What the nights before leave for this one.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Night {
    failed: Option<Failed>,
}

impl Night {
    /// Reads it from the journal, so that a new start of the helper does not begin the night again.
    pub(crate) fn read(journal: &JournalView, now: u64) -> io::Result<Night> {
        let from = now.saturating_sub(BACK);
        let mut failed = None;
        journal.newest_first(|bytes| {
            // Those of 0.1.0 are older than any night.
            let Ok(receipt) = Receipt::parse(bytes) else {
                return false;
            };
            if receipt.kind == Kind::SelfDone
                && receipt.result != "applied"
                && let Target::App(app) = receipt.target
            {
                failed = Some(Failed {
                    app,
                    at: receipt.time,
                });
            }
            failed.is_none() && receipt.time >= from
        })?;
        Ok(Night { failed })
    }

    /// An update failed. That is all for this night.
    pub(crate) fn ends(&mut self, app: &str, now: u64) {
        self.failed = Some(Failed {
            app: app.to_owned(),
            at: now,
        });
    }

    /// Whether one failed in this night already.
    pub(crate) fn is_over(&self, now: u64) -> bool {
        let failed = self.failed.as_ref();
        failed.is_some_and(|failed| now.abs_diff(failed.at) < OVER)
    }

    /// The apps in the order in which they have their turn. The one that failed last is the last one, and those after
    /// it are first. Else an app that fails each night would keep all others from their updates.
    pub(crate) fn turns(&self, mut apps: Vec<String>) -> Vec<String> {
        apps.sort();
        if let Some(failed) = &self.failed {
            let after = apps.partition_point(|app| *app <= failed.app);
            apps.rotate_left(after);
        }
        apps
    }
}
