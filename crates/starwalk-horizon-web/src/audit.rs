//! The audit log and the node policy pages (step 1.5c). Every role reads them (C7 8). Only those who see
//! servers get links to their pages.

use hyper::StatusCode;
use sw_sig::sha256;
use sw_store::View;

use crate::http::Reply;
use crate::members::Ctx;
use crate::session::hex;
use crate::state::App;
use crate::views::audit::{self as view, Decided, Reported, Sent};
use crate::views::proposals::short_digest;
use crate::views::{self, Section};

/// The most receipts and sign ins that the audit log shows.
const MOST_SHOWN: u32 = 200;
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

/// `GET /audit`.
pub(crate) fn log(ctx: &Ctx<'_>) -> Reply {
    let held = match views::view(ctx.app).map(|view: View| view.recent_receipts(MOST_SHOWN)) {
        Some(Ok(held)) => held,
        Some(Err(why)) => return ctx.failed(&format!("the view: {why}")),
        None => Vec::new(),
    };
    let decided: Vec<Decided> = held.iter().filter_map(Decided::of).collect();
    let sign_ins = ctx.app.people().sign_ins(MOST_SHOWN);
    let sign_ins = match sign_ins {
        Ok(sign_ins) => sign_ins,
        Err(why) => return ctx.failed(&format!("the people: {why}")),
    };
    let body = view::log(&decided, &sign_ins, ctx.sees_apps().is_ok(), ctx.app.now());
    ctx.view(
        StatusCode::OK,
        Section::Audit,
        "Audit log",
        &["Audit log"],
        body,
    )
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
