//! `GET /`: the overview.

use sw_docs::config::Mode;
use sw_horizon::form::Form;
use sw_store::{How, Role};

use crate::history::Range;
use crate::http::Reply;
use crate::members::Ctx;
use crate::views::events::Decided;
use crate::views::overview::{First, page};
use crate::views::scene::{Scene, Sheet};
use crate::{activity, handover};

/// The most receipts that the overview reads.
const MOST_READ: u32 = 20;
/// How far it looks back for a sign in with `sw`.
const RECENT: u32 = 200;

/// How far this person is with setting up. It is asked only while there is no server.
fn first(ctx: &Ctx<'_>, empty: bool) -> Result<First, sw_store::Error> {
    let mut first = First {
        finished: handover::finished(ctx.app),
        single: ctx.app.config.mode == Mode::Single,
        signed_with_sw: false,
        has_key: false,
    };
    if empty {
        let people = ctx.app.people();
        let me = &ctx.client.person;
        first.signed_with_sw = people
            .sign_ins(RECENT)?
            .iter()
            .any(|s| s.ok && s.how == How::Key && s.person == *me);
        first.has_key = people.keys()?.iter().any(|(person, _, _)| person == me);
    }
    Ok(first)
}

pub(crate) fn show(ctx: &Ctx<'_>, query: &Form) -> Reply {
    // An Auditor sees neither apps nor servers (C7 8), so the activity is their first page.
    if ctx.client.role == Role::Auditor {
        return activity::show(ctx, query);
    }
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let held = match scene
        .view
        .as_ref()
        .map(|view| view.recent_receipts(MOST_READ))
    {
        Some(Ok(held)) => held,
        Some(Err(why)) => return ctx.failed(&format!("the view: {why}")),
        None => Vec::new(),
    };
    let decided: Vec<Decided> = held.iter().filter_map(Decided::of).collect();
    let first = match first(ctx, scene.nodes.is_empty()) {
        Ok(first) => first,
        Err(why) => return ctx.failed(&format!("the people: {why}")),
    };
    let needs = scene.needs();
    let body = page(
        &scene,
        &needs,
        &decided,
        Range::of(query.get("range")),
        first,
    );
    scene.page(
        &Sheet::live("Overview", "overview", &[("Overview", "/")]),
        &needs,
        body,
    )
}
