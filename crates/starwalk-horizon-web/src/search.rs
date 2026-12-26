//! The search (docs/ui-plan.md sections 8 and 11). It finds, and it leads to actions: "restart photos", Enter, Enter. The
//! address only ever leads to the question. What acts is the form below it, with the token of the session, and the
//! answer of the server is said as after any other press.

use hyper::StatusCode;
use sw_horizon::form::Form;
use sw_store::Role;

use crate::http::Reply;
use crate::members::Ctx;
use crate::views::scene::{Scene, Sheet};
use crate::views::search::{Asked, User, suggested, view};
use sw_ui::page::Typed;

/// `GET /search`. `ours` says that a page of Horizon led here: only then does the next Enter act.
pub(crate) fn show(ctx: &Ctx<'_>, query: &Form, ours: bool) -> Reply {
    let users = if ctx.client.role == Role::Admin {
        let people = ctx.app.people().list();
        match people {
            Ok(people) => people
                .into_iter()
                .map(|person| User {
                    name: person.name,
                    role: person.role,
                    state: person.state,
                })
                .collect(),
            Err(why) => return ctx.failed(&format!("the people: {why}")),
        }
    } else {
        Vec::new()
    };
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let asked = Asked::read(query.get("q"));
    let (body, leads) = view(&scene, &users, &asked, ours);
    let names = suggested(&scene, &users);
    scene.page(
        &Sheet {
            status: StatusCode::OK,
            title: "Search",
            active: "search",
            crumbs: &[("Search", "/search")],
            // Something is typed here.
            live: false,
            switch: None,
            typed: Some(Typed {
                text: asked.text(),
                names: &names,
                focus: !leads,
            }),
        },
        &scene.needs(),
        body,
    )
}
