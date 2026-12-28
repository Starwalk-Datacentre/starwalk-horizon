//! The page that adds an app (docs/ui-plan.md section 8). What is typed here is a list of changes that Horizon keeps for
//! this person and shows to nobody else (C8 5). It does nothing by itself. StarWalk's window asks the server about the
//! image, writes the approval, and the person's key signs it there.

use hyper::StatusCode;
use sw_docs::v2::Action;
use sw_docs::v2::changes::{Change, Changes};
use sw_docs::v2::open::About;
use sw_form::Form;
use sw_store::NewChanges;
use sw_text::{InnerPort, Scalar};

use crate::apps::{MOST_SHOWN, known};
use crate::http::Reply;
use crate::members::Ctx;
use crate::requests::to_window;
use crate::session::sha256;
use crate::time::span;
use crate::views::adding::{self as view, Typed, Wrong};
use crate::views::events::Decided;
use crate::views::scene::{Scene, Sheet};

/// The longest name of an image that anybody types.
const MOST_IMAGE: usize = 300;
/// How long a server keeps the name of an app that was removed, in seconds (C2 6).
const REMOVED: u64 = 86_460;
/// No app runs with less than this, in megabytes.
pub(crate) const LEAST_MEMORY: u32 = 16;

fn page(ctx: &Ctx<'_>, typed: &Typed, wrong: &Wrong) -> Reply {
    let scene = match Scene::of(ctx) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let status = if *wrong == Wrong::default() {
        StatusCode::OK
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    scene.page(
        &Sheet {
            status,
            live: false,
            ..Sheet::live("Add app", "apps", &[("Apps", "/apps"), ("Add app", "")])
        },
        &scene.needs(),
        view::add(&scene, typed, wrong),
    )
}

/// `GET /add-app`.
pub(crate) fn form(ctx: &Ctx<'_>, query: &Form) -> Reply {
    if let Err(denied) = ctx.writer() {
        return denied;
    }
    let typed = Typed {
        server: query.get("server").to_owned(),
        name: query.get("name").to_owned(),
        ..Typed::default()
    };
    page(ctx, &typed, &Wrong::default())
}

/// What may be left out: the port, and the most memory in megabytes.
type More = (Option<InnerPort>, Option<u32>);

/// Until when a server refuses a new app with this name, because one was removed there (C2 6). An old approval of it
/// could otherwise bring it back.
fn removed_until(scene: &Scene<'_>, node: &str, app: &str) -> Option<u64> {
    let view = scene.view.as_ref()?;
    let held = view.app_receipts(node, app, MOST_SHOWN);
    let held = held
        .map_err(|why| scene.log(&format!("the view: {why}")))
        .ok()?;
    let mut all = held.iter().filter_map(Decided::of);
    // What was refused since then changed nothing.
    let last = all.find(Decided::done)?;
    let end = last.at().saturating_add(REMOVED);
    (last.action == Some(Action::Remove) && end > scene.now).then_some(end)
}

/// What is wrong with what was typed, and the rest of it as numbers. What the image is called is for the window to read: it asks the
/// server, and says there what it found.
fn check(scene: &Scene<'_>, typed: &Typed) -> Result<More, Wrong> {
    let mut wrong = Wrong::default();
    if typed.image.is_empty() || typed.image.len() > MOST_IMAGE {
        wrong.image = "Type the name of an image, such as nginx.".to_owned();
    } else if typed.image.contains(char::is_whitespace) || typed.image.contains("://") {
        wrong.image =
            "Only the name of the image, such as nginx or ghcr.io/example/app.".to_owned();
    } else if Scalar::Text.parse(&typed.image).is_err() {
        wrong.image = "The name of an image has only letters, digits and . : / - _".to_owned();
    }
    if Scalar::Name.parse(&typed.name).is_err() {
        wrong.name =
            "Use 1 to 40 lowercase letters, digits and hyphens, starting with a letter or a digit."
                .to_owned();
    }
    let port = if typed.port.is_empty() {
        None
    } else {
        let port = Scalar::InnerPort.parse(&typed.port).ok();
        let port = port.and_then(|port| port.as_inner_port());
        if port.is_none() {
            wrong.port = "A port is a number from 1 to 65535.".to_owned();
        }
        port
    };
    let memory = if typed.memory.is_empty() {
        None
    } else {
        let memory = typed.memory.parse().ok().filter(|mb| *mb >= LEAST_MEMORY);
        if memory.is_none() {
            wrong.memory = format!("A number of megabytes, at least {LEAST_MEMORY}.");
        }
        memory
    };
    match view::servers(scene).find(|node| node.name == typed.server) {
        None => {
            wrong.server = "Choose a server that is online.".to_owned();
        }
        Some(node) => {
            let there = node.report.iter().flat_map(|report| &report.apps);
            if wrong.name.is_empty() && there.into_iter().any(|app| app.name == typed.name) {
                wrong.name = format!("{} has an app called {} already.", node.name, typed.name);
            } else if wrong.name.is_empty()
                && let Some(end) = removed_until(scene, &node.name, &typed.name)
            {
                wrong.name = format!(
                    "{} was removed from {} and its name is free again in {}. Until then, use another name.",
                    typed.name,
                    node.name,
                    span(end.saturating_sub(scene.now))
                );
            }
        }
    }
    if wrong == Wrong::default() {
        Ok((port, memory))
    } else {
        Err(wrong)
    }
}

/// `POST /apps/<node>/<app>/changes`: goes on with what this person chose for an app and has not approved yet.
pub(crate) fn go_on(ctx: &Ctx<'_>, node: &str, app: &str) -> Reply {
    if let Err(denied) = ctx.writer() {
        return denied;
    }
    match known(ctx, node, app) {
        Ok(false) => {}
        Ok(true) => return ctx.missing(),
        Err(reply) => return reply,
    }
    // The people are let go before a page is made, which reads them too.
    let held = ctx.app.people().changes(&ctx.client.person, node, app);
    match held {
        Ok(Some(_)) => {}
        Ok(None) => return ctx.missing(),
        Err(why) => return ctx.failed(&format!("the changes: {why}")),
    }
    let about = About::Change {
        node: node.to_owned(),
        app: app.to_owned(),
    };
    to_window(ctx, about, |scene, address| {
        let what = format!("Change {app} on {node}");
        view::opens(scene, &what, node, &scene.place(node, Some(app)), address)
    })
}

/// `POST /add-app`: keeps what was typed, and goes on to StarWalk's window.
pub(crate) fn add(ctx: &Ctx<'_>, form: &Form) -> Reply {
    if let Err(denied) = ctx.writer() {
        return denied;
    }
    let field = |name| form.get(name).trim().to_owned();
    let typed = Typed {
        image: field("image"),
        name: field("name"),
        port: field("port"),
        memory: field("memory"),
        server: field("server"),
    };
    let (port, memory) = {
        let scene = match Scene::of(ctx) {
            Ok(scene) => scene,
            Err(reply) => return reply,
        };
        match check(&scene, &typed) {
            Ok(more) => more,
            Err(wrong) => return page(ctx, &typed, &wrong),
        }
    };
    let container = typed.name.clone();
    let mut changes = vec![Change::Image {
        container: container.clone(),
        typed: typed.image.clone(),
    }];
    changes.extend(port.map(|port| Change::Port { container, port }));
    changes.extend(memory.map(|most| Change::Memory(Some(most))));
    let list = Changes {
        node: typed.server.clone(),
        app: typed.name.clone(),
        approval: None,
        by: ctx.client.person.clone(),
        time: ctx.app.now(),
        changes,
    };
    let list = match list.to_bytes() {
        Ok(list) => list,
        Err(why) => return ctx.failed(&format!("a list of changes: {why}")),
    };
    let new = NewChanges {
        person: &ctx.client.person,
        node: &typed.server,
        app: &typed.name,
        list: &list,
        digest: &sha256(&list),
    };
    let kept = ctx.app.people().put_changes(&new, ctx.app.now());
    match kept {
        Ok(true) => {}
        Ok(false) => {
            let wrong = Wrong {
                name: "You began 100 apps and changes and finished none of them. Finish one first, or wait until the oldest are gone."
                    .to_owned(),
                ..Wrong::default()
            };
            return page(ctx, &typed, &wrong);
        }
        Err(why) => return ctx.failed(&format!("the changes: {why}")),
    }
    let about = About::Change {
        node: typed.server.clone(),
        app: typed.name.clone(),
    };
    to_window(ctx, about, |scene, address| {
        let what = format!("Add {} to {}", typed.name, typed.server);
        let back = scene.place(&typed.server, None);
        view::opens(scene, &what, &typed.server, &back, address)
    })
}
