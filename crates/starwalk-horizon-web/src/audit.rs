//! The node policy page (step 1.5c). Every role reads it (C7 8). Only those who see servers get links to their pages.

use hyper::StatusCode;
use sw_sig::sha256;

use crate::http::Reply;
use crate::members::Ctx;
use crate::session::hex;
use crate::state::App;
use crate::views::audit::{self as view, Reported, Sent};
use crate::views::proposals::short_digest;
use crate::views::{self, Section};

/// The most bundles that the node policy page shows, each with its text.
const MOST_BUNDLES: u32 = 10;

/// The bundles that Horizon was given, newest first. The lock on the people is let go before a page is drawn,
/// for drawing takes it too.
fn sent(app: &App) -> Result<Vec<Sent>, sw_store::Error> {
    let people = app.people();
    let mut sent = Vec::new();
    for bundle in people.bundles(MOST_BUNDLES)? {
        let to = people.bundle_nodes(&bundle.id)?;
        let digest =
            sha256(&bundle.policy).map_or_else(|_| String::new(), |d| short_digest(&hex(&d)));
        sent.push(Sent {
            version: bundle.version,
            digest,
            by: bundle.submitter,
            at: bundle.created,
            to,
            text: String::from_utf8_lossy(&bundle.policy).into_owned(),
        });
    }
    Ok(sent)
}

/// `GET /policy`.
pub(crate) fn policy(ctx: &Ctx<'_>) -> Reply {
    let reported: Vec<Reported> = views::fleet(ctx.app)
        .into_iter()
        .map(|node| Reported {
            cut: node.cut,
            last: node.last,
            policy: node.report.as_ref().map(|report| {
                let source = match report.policy_source.as_str() {
                    "bundle" => "a bundle",
                    "local" => "the file on the server",
                    _ => "no policy",
                };
                (
                    report.policy_version,
                    short_digest(&hex(&report.policy_digest)),
                    source,
                )
            }),
            node: node.name,
        })
        .collect();
    let sent = match sent(ctx.app) {
        Ok(sent) => sent,
        Err(why) => return ctx.failed(&format!("the bundles: {why}")),
    };
    let body = view::policy(&reported, &sent, ctx.sees_apps().is_ok(), ctx.app.now());
    ctx.view(
        StatusCode::OK,
        Section::Policy,
        "Node policy",
        &["Node policy"],
        body,
    )
}
