//! How long Horizon keeps an approval (C8 5): as long as a server's report names it, as the one in force or beside a
//! copy, and 30 days longer. So a person can always read what an app may do, and who allowed it. Any other request goes
//! 30 days after it has ended.
//!
//! What a server says can keep only what was sent to that server. And what Horizon does not know, it does not take for a
//! no: while the report of a server is missing, does not read or is too old to name an approval, that one stays.
//!
//! What a person chose on a page and never allowed goes 30 days after they touched it last.

use std::collections::BTreeSet;

use sw_horizon::registry::{self, Lookup};
use sw_store::{Error, View};

use crate::state::App;
use crate::{seen, views};

/// What a server is known to need.
struct Needs {
    approvals: BTreeSet<[u8; 32]>,
    /// When Horizon knew it.
    at: u64,
}

/// Goes over the requests of every server once, and over what people chose.
pub(crate) fn pass(app: &App) {
    if let Err(why) = each(app) {
        (app.log)(&format!("the approvals: {why}"));
    }
    let purged = app.people().purge_changes(app.now());
    if let Err(why) = purged {
        (app.log)(&format!("the changes: {why}"));
    }
}

fn each(app: &App) -> Result<(), Error> {
    let nodes = app.people().proposal_nodes()?;
    if nodes.is_empty() {
        return Ok(());
    }
    let view = views::view(app);
    for node in nodes {
        let Some(needs) = needs(app, view.as_ref(), &node)? else {
            continue;
        };
        let mut people = app.people();
        people.keep_approvals(&node, &needs.approvals, needs.at, app.now())?;
    }
    Ok(())
}

/// `None` when Horizon cannot know. A server that is cut off needs nothing any more.
fn needs(app: &App, view: Option<&View>, node: &str) -> Result<Option<Needs>, Error> {
    match registry::look(&app.layout, node) {
        Lookup::Missing | Lookup::Revoked(_) => Ok(Some(Needs {
            approvals: BTreeSet::new(),
            at: app.now(),
        })),
        Lookup::Damaged(_) => Ok(None),
        Lookup::Active(_) => {
            let Some(view) = view else {
                return Ok(None);
            };
            let held = view.report(node)?;
            Ok(held.and_then(|(at, document)| {
                seen::approvals(&document).map(|approvals| Needs { approvals, at })
            }))
        }
    }
}
