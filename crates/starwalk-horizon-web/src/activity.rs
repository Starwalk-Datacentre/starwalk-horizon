//! `GET /activity` and its file. Every role reads it (C7 8). It has the receipts of the servers and the sign-ins here.

use hyper::body::Bytes;
use sw_horizon::form::Form;
use sw_store::SignIn;

use crate::http::{Reply, attachment};
use crate::members::Ctx;
use crate::views;
use crate::views::activity::{self as view, Asked, Event};
use crate::views::events::Decided;
use crate::views::scene::{Scene, Sheet};

/// The most receipts and the most sign-ins that are read, the newest of each.
const MOST_READ: u32 = 2000;

fn read(ctx: &Ctx<'_>) -> Result<(Vec<Decided>, Vec<SignIn>, bool), Reply> {
    let held = match views::view(ctx.app).map(|view| view.recent_receipts(MOST_READ)) {
        Some(Ok(held)) => held,
        Some(Err(why)) => return Err(ctx.failed(&format!("the view: {why}"))),
        None => Vec::new(),
    };
    let full = u32::try_from(held.len()).unwrap_or(u32::MAX) >= MOST_READ;
    let decided = held.iter().filter_map(Decided::of).collect();
    let sign_ins = ctx.app.people().sign_ins(MOST_READ);
    let sign_ins = sign_ins.map_err(|why| ctx.failed(&format!("the people: {why}")))?;
    Ok((decided, sign_ins, full))
}

/// Both together, newest first.
fn together<'a>(decided: &'a [Decided], sign_ins: &'a [SignIn]) -> Vec<Event<'a>> {
    let mut events: Vec<Event<'a>> = decided
        .iter()
        .map(Event::Done)
        .chain(sign_ins.iter().map(Event::SignIn))
        .collect();
    events.sort_by_key(|event| std::cmp::Reverse(event.at()));
    events
}

/// `GET /activity`.
pub(crate) fn show(ctx: &Ctx<'_>, query: &Form) -> Reply {
    let (decided, sign_ins, full) = match read(ctx) {
        Ok(read) => read,
        Err(reply) => return reply,
    };
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let body = view::page(
        &together(&decided, &sign_ins),
        &Asked::read(query),
        scene.sees,
        full.then_some(MOST_READ),
        scene.now,
    );
    scene.page(
        &Sheet::live("Activity", "activity", &[("Activity", "/activity")]),
        &scene.needs(),
        body,
    )
}

/// `GET /activity/export`: what the page shows with these filters, all of it, for a spreadsheet.
pub(crate) fn export(ctx: &Ctx<'_>, query: &Form) -> Reply {
    let (decided, sign_ins, _) = match read(ctx) {
        Ok(read) => read,
        Err(reply) => return reply,
    };
    let chosen = Asked::read(query).choose(&together(&decided, &sign_ins));
    attachment(
        "horizon-activity.csv",
        "text/csv; charset=utf-8",
        Bytes::from(view::csv(&chosen)),
    )
}
