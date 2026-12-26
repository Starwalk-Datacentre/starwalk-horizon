//! The policy of a server, as its newest report gives it (docs/ui-plan.md section 8): a tab of the server. Horizon shows
//! it and cannot change it. Every role reads it (C7 8, "reports"). An Auditor sees no servers, so they have a list of
//! the policies, which leads to the same page.

use sw_horizon::form::Form;
use sw_horizon::registry::{self, Lookup};
use sw_sig::sha256;

use crate::http::{Reply, redirect};
use crate::members::Ctx;
use crate::state::App;
use crate::views;
use crate::views::policy::{self as view, Sent};
use crate::views::scene::{Scene, Sheet, Switching};

/// The most bundles that Horizon looks through, and shows, each with its text.
const MOST_BUNDLES: u32 = 10;

/// The bundles that Horizon was given for a server, newest first. The lock on the people is let go before a page is
/// drawn, for drawing takes it too.
fn sent(app: &App, node: &str) -> Result<Vec<Sent>, sw_store::Error> {
    let people = app.people();
    let mut sent = Vec::new();
    for bundle in people.bundles(MOST_BUNDLES)? {
        if !people.bundle_nodes(&bundle.id)?.iter().any(|to| to == node) {
            continue;
        }
        sent.push(Sent {
            version: bundle.version,
            digest: sha256(&bundle.policy).ok(),
            by: bundle.submitter,
            at: bundle.created,
            text: String::from_utf8_lossy(&bundle.policy).into_owned(),
        });
    }
    Ok(sent)
}

/// `GET /policy`: the list for those who see no servers. Everybody else has it with each server.
pub(crate) fn list(ctx: &Ctx<'_>) -> Reply {
    if ctx.sees_apps().is_ok() {
        return redirect("/servers");
    }
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let mut nodes = views::fleet_of(ctx.app, scene.view.as_ref());
    nodes.retain(|node| !node.cut);
    scene.page(
        &Sheet::live("Policy", "policy", &[("Policy", "/policy")]),
        &scene.needs(),
        view::list(&nodes, scene.now),
    )
}

/// `GET /servers/{name}/policy`.
pub(crate) fn show(ctx: &Ctx<'_>, name: &str, query: &Form) -> Reply {
    let cut = match registry::look(&ctx.app.layout, name) {
        Lookup::Active(_) => false,
        Lookup::Revoked(_) => true,
        Lookup::Missing => return ctx.missing(),
        Lookup::Damaged(why) => return ctx.failed(&format!("the record of {name}: {why}")),
    };
    let sent = match sent(ctx.app, name) {
        Ok(sent) => sent,
        Err(why) => return ctx.failed(&format!("the bundles: {why}")),
    };
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let node = views::node(scene.view.as_ref(), name.to_owned(), cut);
    let body = view::one(&scene, &node, query.get("environment"), &sent);
    let server = format!("/servers/{name}");
    let within = [("Servers", "/servers"), (name, server.as_str())];
    let alone = [("Policy", "/policy"), (name, "")];
    let sheet = if scene.sees {
        Sheet {
            switch: Some(Switching::Server(name, "/policy")),
            ..Sheet::live("Policy", "servers", &within)
        }
    } else {
        Sheet::live("Policy", "policy", &alone)
    };
    scene.page(&sheet, &scene.needs(), body)
}
