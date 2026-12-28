//! The app pages: every app that a server reports, and one app with what the server did with it. Whoever sees servers
//! sees apps (C7 8).

use sw_form::Form;
use sw_horizon::registry::{self, Lookup};
use sw_text::Scalar;

use crate::history::Range;
use crate::http::Reply;
use crate::members::Ctx;
use crate::views;
use crate::views::activity::Asked;
use crate::views::app;
use crate::views::apps::{self as view, Filter};
use crate::views::events::Decided;
use crate::views::scene::{Placed, Scene, Sheet, Switching};

/// The most receipts that one app's page shows, and that its activity does.
pub(crate) const MOST_SHOWN: u32 = 30;
const MOST_ACTIVITY: u32 = 200;

/// `GET /apps`.
pub(crate) fn list(ctx: &Ctx<'_>, query: &Form) -> Reply {
    if let Err(reply) = ctx.sees_apps() {
        return reply;
    }
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let body = view::list(&scene, &Filter::read(query));
    scene.page(
        &Sheet::live("Apps", "apps", &[("Apps", "/apps")]),
        &scene.needs(),
        body,
    )
}

/// Whether the two names are names, and the server is one that Horizon knows. `true` when it was cut off.
pub(crate) fn known(ctx: &Ctx<'_>, node: &str, name: &str) -> Result<bool, Reply> {
    if Scalar::Name.parse(node).is_err() || Scalar::Name.parse(name).is_err() {
        return Err(ctx.missing());
    }
    match registry::look(&ctx.app.layout, node) {
        Lookup::Active(_) => Ok(false),
        Lookup::Revoked(_) => Ok(true),
        Lookup::Missing => Err(ctx.missing()),
        Lookup::Damaged(why) => Err(ctx.failed(&format!("the record of {node}: {why}"))),
    }
}

/// The page of one app: `draw` gets its place, when its server reports it, and what the server did with it.
pub(crate) fn page(
    ctx: &Ctx<'_>,
    node: &str,
    name: &str,
    tab: &'static str,
    most: u32,
    draw: impl FnOnce(&Scene<'_>, Placed<'_>, &[Decided]) -> sw_ui::Html,
) -> Reply {
    if let Err(reply) = ctx.sees_apps() {
        return reply;
    }
    let cut = match known(ctx, node, name) {
        Ok(cut) => cut,
        Err(reply) => return reply,
    };
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let held = match scene
        .view
        .as_ref()
        .map(|view| view.app_receipts(node, name, most))
    {
        Some(Ok(held)) => held,
        Some(Err(why)) => return ctx.failed(&format!("the view: {why}")),
        None => Vec::new(),
    };
    let decided: Vec<Decided> = held.iter().filter_map(Decided::of).collect();
    let found = views::node(scene.view.as_ref(), node.to_owned(), cut);
    let running = found
        .report
        .as_ref()
        .and_then(|report| report.apps.iter().find(|a| a.name == name));
    let mut coming = scene.coming();
    let coming = coming.find(|(app, request)| *app == name && request.node == node);
    if running.is_none() && decided.is_empty() && coming.is_none() {
        return ctx.missing();
    }
    let body = match running {
        Some(app) => draw(&scene, Placed { node: &found, app }, &decided),
        None => app::not_there(
            &scene,
            node,
            name,
            coming.map(|(_, request)| request),
            &decided,
        ),
    };
    let here = format!("/apps/{node}/{name}");
    scene.page(
        &Sheet {
            switch: Some(Switching::App(node, name, tab)),
            ..Sheet::live(name, "apps", &[("Apps", "/apps"), (name, &here)])
        },
        &scene.needs(),
        body,
    )
}

/// `GET /apps/{node}/{app}`.
pub(crate) fn show(ctx: &Ctx<'_>, node: &str, name: &str, query: &Form) -> Reply {
    let here =
        (ctx.app.config.node.as_deref() == Some(node)).then_some(ctx.app.config.address.as_str());
    let range = Range::of(query.get("range"));
    page(ctx, node, name, "", MOST_SHOWN, |scene, at, decided| {
        app::one(scene, at, decided, range, here)
    })
}

/// `GET /apps/{node}/{app}/activity`.
pub(crate) fn activity(ctx: &Ctx<'_>, node: &str, name: &str, query: &Form) -> Reply {
    let asked = Asked::read(query);
    page(
        ctx,
        node,
        name,
        "/activity",
        MOST_ACTIVITY,
        |scene, at, decided| app::activity(scene, at, decided, &asked),
    )
}
