//! What a server remembers, in the form of C10 6.1 with one document for each app: how it takes over the state of
//! 0.1.0, what a start does when a part of it is lost (C10 6.4), and what it may forget.

use std::collections::BTreeMap;

use sw_docs::nodestate::REMOVED_KEPT_SECONDS;
use sw_docs::v2::appstate::{AppState, Open};
use sw_docs::v2::nodestate::NodeState;
use sw_docs::v2::{Action, Published, Running, Step, Used};
use sw_text::{Image, InnerPort, Source};

use crate::state::SEEN_KEPT_SECONDS;

/// How long a server waits after it lost its state when no policy says how long an approval may live (C2 6).
pub const LONGEST_VALIDITY: u32 = 86_400;

/// What the unit of an app of 0.1.0 says, and its record does not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unit {
    /// The image that it runs.
    pub image: Image,
    /// The port that the app listens on in its container.
    pub inner: u16,
}

/// How an action of 0.1.0 ended, by its receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended {
    /// The receipt says `applied`.
    pub applied: bool,
    /// When.
    pub time: u64,
}

/// What a server of 0.1.0 left beside its state.
pub trait Before {
    /// The failure of a source that has to be read again later.
    type Error;

    /// The unit of an app. `None` when it has none that can be used, such as after a first deploy that failed.
    ///
    /// # Errors
    /// The unit is there and could not be read.
    fn unit(&self, app: &str, user: &str) -> Result<Option<Unit>, Self::Error>;

    /// How the action with this intent ended. `None` when no receipt but a refusal names it.
    fn ended(&self, id: &str) -> Option<Ended>;

    /// The number of the newest receipt, 0 when there is none.
    fn newest(&self) -> u32;
}

/// The state of 0.1.0 in the form of today (C9 10.5). It starts, stops and changes no app.
///
/// The ids in `[seen]` are left behind, because no approval of version 1 is taken any more. An action that was open
/// stays open, unless its receipt is there. So the receipt that is owed for it is not lost, whatever happens between
/// this and the reconcile of C10 6.4.
///
/// # Errors
/// A unit could not be read. Nothing is decided then.
pub fn take_over<B: Before>(
    old: &sw_docs::NodeState,
    before: &B,
    now: u64,
) -> Result<(NodeState, Vec<AppState>), B::Error> {
    let node = NodeState {
        node: old.node.clone(),
        epoch: old.epoch,
        seq: old.seq,
        bundle: old.bundle,
        quarantine_until: old.quarantine_until,
        created: old.created,
        locked: None,
        clicks: None,
        used: Vec::new(),
    };
    let apps = old
        .apps
        .iter()
        .map(|record| app_of(record, before, now))
        .collect::<Result<_, _>>()?;
    Ok((node, apps))
}

fn app_of<B: Before>(
    record: &sw_docs::AppRecord,
    before: &B,
    now: u64,
) -> Result<AppState, B::Error> {
    let mut removed = record.removed;
    let mut open = None;
    if let Some(old) = &record.open {
        let remove = old.action == "remove";
        match before.ended(&old.id) {
            // The crash came after the receipt and before the state was saved.
            Some(ended) if ended.applied && remove => removed = Some(ended.time),
            Some(_) => {}
            None => {
                open = Some(Open {
                    id: Some(old.id.clone()),
                    digest: old.digest,
                    action: if remove {
                        Action::Remove
                    } else {
                        Action::Deploy
                    },
                    // 0.1.0 did not write down its step. At this one the server cleans up and brings nothing back.
                    step: Step::Fetch,
                    rseq: before.newest(),
                    copy: None,
                });
            }
        }
    }
    let unit = match removed {
        Some(_) => None,
        None => before.unit(&record.name, &record.user)?,
    };
    // One container, which has the name of the app. Without a unit nothing runs, and no port leads anywhere.
    let ports = unit
        .as_ref()
        .zip(record.port)
        .map(|(unit, host)| Published {
            container: record.name.clone(),
            inner: InnerPort {
                port: unit.inner,
                udp: false,
            },
            host,
        });
    let runs = unit.map(|unit| Running {
        container: record.name.clone(),
        source: Source {
            registry: unit.image.registry,
            path: unit.image.path,
        },
        tag: None,
        digest: unit.image.digest,
        // When 0.1.0 first saw this content is not known. It was not later than now.
        seen: now,
    });
    Ok(AppState {
        app: record.name.clone(),
        environment: record.environment.clone(),
        generation: record.generation,
        user: record.user.clone(),
        form: 1,
        approval: None,
        removed,
        data_kept: false,
        stopped: false,
        self_off: false,
        undo_until: None,
        docker_until: None,
        open,
        ports: ports.into_iter().collect(),
        runs: runs.into_iter().collect(),
        before: Vec::new(),
        not_again: Vec::new(),
        copies: Vec::new(),
        clicked: Vec::new(),
        used: Vec::new(),
    })
}

/// The state that a start goes on with, by the table of C10 6.4: what was read of the state, and the epoch of the
/// journal, each `None` when it is lost. The second value says that the journal starts anew, with the receipt
/// `journal_reset`.
#[must_use]
pub fn after_loss(
    node: &str,
    state: Option<NodeState>,
    journal_epoch: Option<u32>,
    max_validity: Option<u32>,
    now: u64,
) -> (NodeState, bool) {
    let epoch = journal_epoch.unwrap_or_else(|| {
        let next = state.as_ref().map_or(0, |s| s.epoch.saturating_add(1));
        low(now).max(next)
    });
    let state = match state {
        Some(state) => NodeState { epoch, ..state },
        None => NodeState {
            node: node.to_owned(),
            epoch,
            // A report number must not repeat: the clock is past any count kept before.
            seq: low(now),
            bundle: None,
            quarantine_until: Some(waits_until(max_validity, now)),
            created: now,
            // Nobody can know whether the server was locked.
            locked: Some(now),
            clicks: None,
            used: Vec::new(),
        },
    };
    (state, journal_epoch.is_none())
}

/// Until when approvals are `state_lost` after a loss that was found now, of the whole state or of one app's: each
/// that was signed before it has expired by then (C2 6).
#[must_use]
pub fn waits_until(max_validity: Option<u32>, now: u64) -> u64 {
    now.saturating_add(u64::from(max_validity.unwrap_or(LONGEST_VALIDITY)))
        .saturating_add(SEEN_KEPT_SECONDS)
}

/// Drops the ids that are 60 seconds past their time, and gives the names of the apps whose files may go: removed
/// 86460 seconds ago, and with no data left (C10 6.1).
#[must_use]
pub fn prune(node: &mut NodeState, apps: &mut BTreeMap<String, AppState>, now: u64) -> Vec<String> {
    node.used.retain(|used| remembered(used, now));
    for app in apps.values_mut() {
        app.used.retain(|used| remembered(used, now));
    }
    apps.iter()
        .filter(|(_, app)| is_over(app, now))
        .map(|(name, _)| name.clone())
        .collect()
}

/// An id is remembered until 60 seconds past its time (C2 6).
pub(super) fn remembered(used: &Used, now: u64) -> bool {
    now <= used.until.saturating_add(SEEN_KEPT_SECONDS)
}

/// Nothing needs to be known of this app any more: it was removed 86460 seconds ago, and no data of it is left.
pub(super) fn is_over(app: &AppState, now: u64) -> bool {
    let over = |at: u64| now > at.saturating_add(REMOVED_KEPT_SECONDS);
    !app.data_kept && app.removed.is_some_and(over)
}

/// The clock as the 32 bit number of an epoch or a report, held at the largest.
fn low(now: u64) -> u32 {
    u32::try_from(now).unwrap_or(u32::MAX)
}
