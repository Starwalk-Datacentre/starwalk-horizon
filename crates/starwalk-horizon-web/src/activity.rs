//! `GET /activity` and its file. Every role reads it (C7 8). It has the receipts of the servers, and the sign-ins and the
//! changes of users here.

use hyper::body::Bytes;
use sw_horizon::form::Form;
use sw_store::{PersonEvent, SignIn};

use crate::http::{Reply, attachment};
use crate::members::Ctx;
use crate::views;
use crate::views::activity::{self as view, Asked, Event};
use crate::views::events::Decided;
use crate::views::scene::{Scene, Sheet};

/// The most receipts, sign-ins and changes of users that are read, the newest of each.
const MOST_READ: u32 = 2000;

/// What was read.
pub(crate) struct Read {
    decided: Vec<Decided>,
    sign_ins: Vec<SignIn>,
    users: Vec<PersonEvent>,
    /// There may be older receipts.
    full: bool,
}

impl Read {
    pub(crate) fn of(ctx: &Ctx<'_>) -> Result<Read, Reply> {
        let held = match views::view(ctx.app).map(|view| view.recent_receipts(MOST_READ)) {
            Some(Ok(held)) => held,
            Some(Err(why)) => return Err(ctx.failed(&format!("the view: {why}"))),
            None => Vec::new(),
        };
        let here = {
            let people = ctx.app.people();
            people
                .sign_ins(MOST_READ)
                .and_then(|sign_ins| Ok((sign_ins, people.person_events(MOST_READ)?)))
        };
        let (sign_ins, users) = here.map_err(|why| ctx.failed(&format!("the people: {why}")))?;
        Ok(Read {
            full: u32::try_from(held.len()).unwrap_or(u32::MAX) >= MOST_READ,
            decided: held.iter().filter_map(Decided::of).collect(),
            sign_ins,
            users,
        })
    }

    /// All of it, newest first.
    pub(crate) fn events(&self) -> Vec<Event<'_>> {
        let mut events: Vec<Event<'_>> = self
            .decided
            .iter()
            .map(Event::Done)
            .chain(self.sign_ins.iter().map(Event::SignIn))
            .chain(self.users.iter().map(Event::User))
            .collect();
        events.sort_by_key(|event| std::cmp::Reverse(event.at()));
        events
    }
}

/// `GET /activity`.
pub(crate) fn show(ctx: &Ctx<'_>, query: &Form) -> Reply {
    let read = match Read::of(ctx) {
        Ok(read) => read,
        Err(reply) => return reply,
    };
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let body = view::page(
        &read.events(),
        &Asked::read(query),
        scene.opens(),
        read.full.then_some(MOST_READ),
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
    let read = match Read::of(ctx) {
        Ok(read) => read,
        Err(reply) => return reply,
    };
    let chosen = Asked::read(query).choose(&read.events());
    attachment(
        "horizon-activity.csv",
        "text/csv; charset=utf-8",
        Bytes::from(view::csv(&chosen)),
    )
}
