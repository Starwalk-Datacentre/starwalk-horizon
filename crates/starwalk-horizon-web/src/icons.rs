//! Choosing the icon of an app or of a server (docs/ui-plan.md section 5). It is a picture on the pages of Horizon: no
//! server hears of it, nothing about it is signed, and it proves nothing. Whoever may press the daily buttons may
//! choose one.

use sw_horizon::form::Form;
use sw_text::Scalar;
use sw_ui::library::{Library, chosen};
use sw_ui::page::Told;

use crate::http::{Reply, redirect};
use crate::members::Ctx;
use crate::pressed::tell;
use crate::views::icon::{self as view, Asked};
use crate::views::scene::{Placed, Scene, Sheet};

/// What an icon is for.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Of<'a> {
    App(&'a str, &'a str),
    Server(&'a str),
}

impl<'a> Of<'a> {
    pub(crate) const fn name(self) -> &'a str {
        match self {
            Of::App(_, name) | Of::Server(name) => name,
        }
    }

    const fn row(self) -> (&'a str, Option<&'a str>) {
        match self {
            Of::App(node, app) => (node, Some(app)),
            Of::Server(node) => (node, None),
        }
    }

    pub(crate) fn address(self) -> String {
        match self {
            Of::App(node, app) => format!("/apps/{node}/{app}"),
            Of::Server(node) => format!("/servers/{node}"),
        }
    }
}

/// The scene, when this person may choose an icon and what it is for is there now.
fn there<'a>(ctx: &'a Ctx<'a>, of: Of<'_>) -> Result<Scene<'a>, Reply> {
    ctx.writer()?;
    let (node, app) = of.row();
    if Scalar::Name.parse(node).is_err() {
        return Err(ctx.missing());
    }
    let scene = Scene::of(ctx)?;
    let held = scene
        .nodes
        .iter()
        .find(|found| found.name == node)
        .is_some_and(|found| {
            app.is_none_or(|app| {
                let report = found.report.as_ref();
                report.is_some_and(|report| report.apps.iter().any(|held| held.name == app))
            })
        });
    if held { Ok(scene) } else { Err(ctx.missing()) }
}

/// `GET /apps/{node}/{app}/icon` and `/servers/{name}/icon`.
pub(crate) fn show(ctx: &Ctx<'_>, of: Of<'_>, query: &Form) -> Reply {
    let scene = match there(ctx, of) {
        Ok(scene) => scene,
        Err(reply) => return reply,
    };
    let (name, app) = of.row();
    let Some(node) = scene.nodes.iter().find(|node| node.name == name) else {
        return ctx.missing();
    };
    let apps = node.report.iter().flat_map(|report| &report.apps);
    let placed = app.and_then(|app| {
        apps.into_iter()
            .find(|held| held.name == app)
            .map(|app| Placed { node, app })
    });
    let body = view::page(&scene, of, node, placed, &Asked::read(query));
    let here = of.address();
    let list = match of {
        Of::App(..) => ("Apps", "/apps"),
        Of::Server(_) => ("Servers", "/servers"),
    };
    let crumbs = [list, (of.name(), &*here), ("Icon", "")];
    let sheet = Sheet {
        // Something is typed here.
        live: false,
        ..Sheet::live(
            "Icon",
            if app.is_some() { "apps" } else { "servers" },
            &crumbs,
        )
    };
    scene.page(&sheet, &scene.needs(), body)
}

/// `POST` to the same address: takes an icon, or goes back to the one that Horizon finds by itself.
pub(crate) fn choose(ctx: &Ctx<'_>, of: Of<'_>, form: &Form) -> Reply {
    if let Err(reply) = there(ctx, of) {
        return reply;
    }
    let letters = form.get("letters");
    let icon = match (form.get("icon"), letters) {
        ("", "") => None,
        ("", letters) => Some((Library::Letters, letters)),
        (icon, _) => icon
            .split_once(':')
            .and_then(|(library, name)| Some((Library::of(library)?, name))),
    };
    let automatic = form.get("verb") == "automatic";
    let told = |good, words: String| {
        tell(
            ctx,
            Told {
                good,
                words,
                again: false,
            },
        );
        redirect(&Asked::read(form).address(&format!("{}/icon", of.address())))
    };
    let picked = icon.filter(|(library, name)| chosen(*library, name).is_some());
    if picked.is_none() && !automatic {
        let words = if letters.is_empty() {
            "This icon does not exist. Select another one."
        } else {
            "Use one or two letters or digits."
        };
        return told(false, words.to_owned());
    }
    let (node, app) = of.row();
    let row = picked.map(|(library, name)| (library.as_str(), name));
    let kept = ctx.app.people().set_icon(node, app, row);
    if let Err(why) = kept {
        return ctx.failed(&format!("the people: {why}"));
    }
    (ctx.app.log)(&format!(
        "the icon of {}{} was changed by {}",
        app.map(|app| format!("{app} on ")).unwrap_or_default(),
        node,
        ctx.client.person
    ));
    told(
        true,
        match picked {
            Some(_) => format!("Icon of {} changed.", of.name()),
            None => format!("{} has its automatic icon again.", of.name()),
        },
    )
}
