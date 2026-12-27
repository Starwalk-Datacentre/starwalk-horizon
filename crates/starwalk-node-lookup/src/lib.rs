//! The lookup of a node: `starwalk-node-lookup` (contract C10 5.1).
//!
//! The helper starts it for one question, through a socket that only root may open. It asks a registry that the helper
//! names from the policy, reads what comes back, and answers in StarWalk text. It runs as a user of its own, without
//! files, rights or another socket: this is where the replies of strangers are read, and not in the helper.

pub mod address;
pub mod json;
pub mod registry;
pub mod serve;
pub mod web;

use std::time::Duration;

use sw_docs::v2::lookup::{Found, Lookup, Miss, Outcome};

use web::Internet;

/// The most time for one question, with all its requests (C10 5.1).
pub const WITHIN: Duration = Duration::from_secs(30);

/// Answers a question from the internet, as this server sees it.
#[must_use]
pub fn answer(question: &Lookup) -> Found {
    let own = registry::host_of(&question.source.registry);
    let web =
        web::trusted().and_then(|trusted| Internet::new(own, question.private, &trusted, WITHIN));
    match web {
        Some(mut web) => registry::answer(question, registry::this_computer(), &mut web),
        // A server that trusts no certificate reaches nobody.
        None => Found {
            ask: question.ask.kind(),
            result: Err(Miss {
                outcome: Outcome::Unreachable,
                retry: None,
            }),
        },
    }
}
