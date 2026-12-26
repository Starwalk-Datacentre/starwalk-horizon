//! The server pages: the list, one server, how to add one, and disconnecting one. Whoever sees apps sees servers
//! (C7 8). Only an Admin adds and disconnects one. Disconnecting takes access away, so it needs no hardware key, only the
//! server's name, typed. Adding is not done here: it happens over the admin's own SSH.

use hyper::StatusCode;
use sw_api::Fail;
use sw_docs::NodeRecord;
use sw_horizon::form::Form;
use sw_horizon::registry::{self, Lookup};
use sw_store::Role;
use sw_ui::page::Told;

use crate::api::nodes::revoke_node;
use crate::history::Range;
use crate::http::{Reply, redirect};
use crate::members::Ctx;
use crate::pressed;
use crate::signing::fingerprint;
use crate::views::activity::Asked;
use crate::views::events::Decided;
use crate::views::scene::{Scene, Sheet, Switching};
use crate::views::{self, Node, servers};

/// The most receipts that a server's page shows, and that its activity does.
const MOST_SHOWN: u32 = 6;
const MOST_ACTIVITY: u32 = 200;

/// `GET /servers`.
pub(crate) fn list(ctx: &Ctx<'_>) -> Reply {
    if let Err(reply) = ctx.sees_apps() {
        return reply;
    }
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    scene.page(
        &Sheet::live("Servers", "servers", &[("Servers", "/servers")]),
        &scene.needs(),
        servers::list(&scene),
    )
}

/// `GET /add-server`.
pub(crate) fn add(ctx: &Ctx<'_>) -> Reply {
    if let Err(reply) = ctx.sees_apps() {
        return reply;
    }
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let config = &ctx.app.config;
    let body = servers::add(
        ctx.client.role == Role::Admin,
        &config.address,
        config.agent_port,
    );
    let crumbs = [("Servers", "/servers"), ("Add server", "/add-server")];
    scene.page(
        &Sheet {
            live: false,
            ..Sheet::live("Add server", "servers", &crumbs)
        },
        &scene.needs(),
        body,
    )
}

/// The page of one server.
fn page(
    ctx: &Ctx<'_>,
    name: &str,
    tab: &'static str,
    most: u32,
    draw: impl FnOnce(&Scene<'_>, &Node, &NodeRecord, &[Decided]) -> sw_ui::Html,
) -> Reply {
    if let Err(reply) = ctx.sees_apps() {
        return reply;
    }
    let (record, cut) = match registry::look(&ctx.app.layout, name) {
        Lookup::Active(record) => (record, false),
        Lookup::Revoked(record) => (record, true),
        Lookup::Missing => return ctx.missing(),
        Lookup::Damaged(why) => return ctx.failed(&format!("the record of {name}: {why}")),
    };
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let held = match scene
        .view
        .as_ref()
        .map(|view| view.node_receipts(name, most))
    {
        Some(Ok(held)) => held,
        Some(Err(why)) => return ctx.failed(&format!("the view: {why}")),
        None => Vec::new(),
    };
    let decided: Vec<Decided> = held.iter().filter_map(Decided::of).collect();
    let node = views::node(scene.view.as_ref(), name.to_owned(), cut);
    let body = draw(&scene, &node, &record, &decided);
    let here = format!("/servers/{name}");
    scene.page(
        &Sheet {
            switch: Some(Switching::Server(name, tab)),
            ..Sheet::live(name, "servers", &[("Servers", "/servers"), (name, &here)])
        },
        &scene.needs(),
        body,
    )
}

/// `GET /servers/{name}`.
pub(crate) fn show(ctx: &Ctx<'_>, name: &str, query: &Form) -> Reply {
    let range = Range::of(query.get("range"));
    let config = &ctx.app.config;
    page(ctx, name, "", MOST_SHOWN, |scene, node, record, decided| {
        let shown = servers::Shown {
            node,
            key: &fingerprint(&record.report_key),
            added_by: &record.by,
            added: record.enrolled,
            horizon: (&config.address, config.agent_port),
            here: config.node.as_deref() == Some(name),
        };
        servers::one(scene, &shown, decided, range)
    })
}

/// `GET /servers/{name}/activity`.
pub(crate) fn activity(ctx: &Ctx<'_>, name: &str, query: &Form) -> Reply {
    let asked = Asked::read(query);
    page(
        ctx,
        name,
        "/activity",
        MOST_ACTIVITY,
        |scene, node, _, decided| servers::activity(scene, node, decided, &asked),
    )
}

fn removal_page(ctx: &Ctx<'_>, name: &str, error: &str, status: StatusCode) -> Reply {
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    // By its last report, also when a try before this one cut it off already.
    let apps = scene
        .nodes
        .iter()
        .find(|node| node.name == name)
        .and_then(|node| node.report.as_ref())
        .map(|report| report.apps.len());
    let body = servers::remove(name, apps, &ctx.signed.csrf(), error);
    let here = format!("/servers/{name}");
    let crumbs = [("Servers", "/servers"), (name, &*here), ("Disconnect", "")];
    scene.page(
        &Sheet {
            status,
            live: false,
            ..Sheet::live("Disconnect a server", "servers", &crumbs)
        },
        &scene.needs(),
        body,
    )
}

/// Whether an Admin asks about a server that is there, and whether it is cut off already. A server that is cut
/// off can be cut off again, so that a try that stopped half way can be made again.
fn removable(ctx: &Ctx<'_>, name: &str) -> Result<bool, Reply> {
    ctx.admin()?;
    match registry::look(&ctx.app.layout, name) {
        Lookup::Active(_) => Ok(false),
        Lookup::Revoked(_) => Ok(true),
        Lookup::Missing => Err(ctx.missing()),
        Lookup::Damaged(why) => Err(ctx.failed(&format!("the record of {name}: {why}"))),
    }
}

/// `GET /servers/{name}/remove`.
pub(crate) fn removal_form(ctx: &Ctx<'_>, name: &str) -> Reply {
    match removable(ctx, name) {
        Ok(false) => removal_page(ctx, name, "", StatusCode::OK),
        Ok(true) => redirect(&format!("/servers/{name}")),
        Err(reply) => reply,
    }
}

/// `POST /servers/{name}/remove`.
pub(crate) async fn remove(ctx: &Ctx<'_>, name: &str, form: &Form) -> Reply {
    if let Err(reply) = removable(ctx, name) {
        return reply;
    }
    if form.get("confirm") != name {
        return removal_page(
            ctx,
            name,
            "Type the server name exactly.",
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    }
    match revoke_node(ctx.app, name).await {
        Ok(()) => {
            (ctx.app.log)(&format!("removed: {name} by {}", ctx.client.person));
            pressed::tell(
                ctx,
                Told {
                    good: true,
                    words: format!("{name} is disconnected. Its apps keep running."),
                    again: false,
                },
            );
            redirect(&format!("/servers/{name}"))
        }
        Err(Fail::NotFound) => ctx.missing(),
        Err(_) => removal_page(
            ctx,
            name,
            "That did not finish. Try again, or run swh node revoke as root on the Horizon host.",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
    }
}
