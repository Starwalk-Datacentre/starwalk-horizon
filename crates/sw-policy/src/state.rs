//! What the node remembers between decisions: what it may forget (C10 6.1), what an ended action
//! changes, and what a start after a crash or a loss does (C10 6.4), as pure functions.

use sw_docs::{NodeState, Policy};

use crate::Clock;

/// How long an accepted id is kept past its expiry, in seconds (C2 6).
pub const SEEN_KEPT_SECONDS: u64 = 60;

/// Drops what the node no longer has to remember: ids 60 seconds past their expiry, and the
/// records of apps removed 86460 seconds ago.
pub fn prune(state: &mut NodeState, now: u64) {
    state
        .seen
        .retain(|seen| now <= seen.expires.saturating_add(SEEN_KEPT_SECONDS));
    state.apps.retain(|app| {
        app.removed
            .is_none_or(|at| now <= at.saturating_add(sw_docs::nodestate::REMOVED_KEPT_SECONDS))
    });
}

/// Clears the open record of an app whose action ended. A removal that succeeded marks the app
/// removed and frees its port. Says whether there was an open record.
pub fn action_ended(state: &mut NodeState, app: &str, succeeded: bool, now: u64) -> bool {
    let Some(record) = state.apps.iter_mut().find(|r| r.name == app) else {
        return false;
    };
    let Some(open) = record.open.take() else {
        return false;
    };
    if succeeded && open.action == "remove" {
        record.removed = Some(now);
        record.port = None;
    }
    true
}

/// What the helper can ask of its journal at start.
pub trait Journal {
    /// The journal's epoch.
    fn epoch(&self) -> u32;
    /// Whether there is a receipt whose `ref` is this intent id.
    fn has_intent(&self, id: &str) -> bool;
    /// Whether there is a receipt whose `digest` is this.
    fn has_digest(&self, digest: &[u8; 32]) -> bool;
}

/// A receipt that the start owes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owed {
    /// An intent that was open: `failed` with `interrupted`, with no signature sections.
    Interrupted {
        /// The app.
        app: String,
        /// The intent's id.
        id: String,
        /// The intent's digest.
        digest: [u8; 32],
        /// The app's generation.
        generation: u32,
    },
    /// A bundle whose rename had finished: `installed`.
    Installed {
        /// The policy's digest.
        digest: [u8; 32],
    },
    /// A bundle whose files had not changed: `failed` with `interrupted`.
    BundleInterrupted {
        /// The bundle's digest.
        digest: [u8; 32],
    },
}

/// The state a start begins with, and what it writes first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovered {
    /// The state to save.
    pub state: NodeState,
    /// The journal was lost: the first receipt is kind `local`, result `changed`, code
    /// `journal_reset`, in a new epoch.
    pub journal_reset: bool,
    /// The receipts owed, in order.
    pub owed: Vec<Owed>,
}

/// What a start knows: the node's name, the journal and the state if they can be read, and the
/// policy in force with its digest.
#[derive(Debug)]
pub struct Start<'a, J> {
    /// The node's name.
    pub node: &'a str,
    /// The journal, or `None` when it is lost.
    pub journal: Option<&'a J>,
    /// The state, or `None` when it is lost.
    pub state: Option<NodeState>,
    /// The policy in force, or none.
    pub policy: Option<&'a Policy>,
    /// The digest of the policy file now in place.
    pub policy_digest: Option<[u8; 32]>,
}

/// The four cases of C10 6.4, and then reconcile. It starts and stops no app.
#[must_use]
pub fn recover<J: Journal>(start: Start<'_, J>, clock: &impl Clock) -> Recovered {
    let now = clock.now();
    let journal_reset = start.journal.is_none();
    let epoch = match (start.journal, &start.state) {
        (Some(journal), _) => journal.epoch(),
        // A new epoch is the larger of the clock and the old epoch plus 1.
        (None, Some(state)) => low(now).max(state.epoch.saturating_add(1)),
        (None, None) => low(now),
    };
    let mut state = start.state.unwrap_or_else(|| {
        // A lost state: every intent signed before the loss expires within `max_validity`, so
        // the node waits that long and the skew. With no policy to say how long, it waits the
        // longest a policy can allow.
        let longest = start.policy.map_or(86_400, |p| u64::from(p.max_validity));
        NodeState {
            node: start.node.to_owned(),
            epoch,
            // A report number must not repeat: the clock is past any count kept before.
            seq: low(now),
            bundle: None,
            quarantine_until: Some(now.saturating_add(longest).saturating_add(60)),
            created: now,
            apps: Vec::new(),
            seen: Vec::new(),
        }
    });
    state.epoch = epoch;

    let mut owed = Vec::new();
    for app in &mut state.apps {
        if let Some(open) = app.open.take()
            && !start.journal.is_some_and(|j| j.has_intent(&open.id))
        {
            owed.push(Owed::Interrupted {
                app: app.name.clone(),
                id: open.id,
                digest: open.digest,
                generation: app.generation,
            });
        }
    }
    if let Some((_, digest)) = state.bundle
        && !start.journal.is_some_and(|j| j.has_digest(&digest))
    {
        owed.push(if start.policy_digest == Some(digest) {
            Owed::Installed { digest }
        } else {
            Owed::BundleInterrupted { digest }
        });
    }
    prune(&mut state, now);
    Recovered {
        state,
        journal_reset,
        owed,
    }
}

/// The clock as the 32 bit number of an epoch or a report, held at the largest.
fn low(now: u64) -> u32 {
    u32::try_from(now).unwrap_or(u32::MAX)
}
