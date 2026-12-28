//! The page that adds an app by its image.

use sw_ui::page::{Weight, block, choose_one, command, facts, field, head, note};
use sw_ui::press::{Act, Look, go, submit};
use sw_ui::{Html, Icon, html};

use super::Node;
use super::scene::{Scene, Sheet};
use crate::http::Reply;

/// What somebody typed.
#[derive(Clone, Debug, Default)]
pub(crate) struct Typed {
    pub image: String,
    pub name: String,
    pub port: String,
    pub memory: String,
    pub server: String,
}

/// What is wrong with it, for each field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Wrong {
    pub image: String,
    pub name: String,
    pub port: String,
    pub memory: String,
    pub server: String,
}

/// The servers that can take an app now: they report, and in the form of today.
pub(crate) fn servers<'a>(scene: &'a Scene<'_>) -> impl Iterator<Item = &'a Node> {
    scene.nodes.iter().filter(|node| {
        node.reporting(scene.now) && node.report.as_ref().is_some_and(|report| !report.outdated)
    })
}

/// Whether the rules of an environment there ask for a memory limit of each app.
fn needs_memory(node: &Node) -> bool {
    let rules = node.report.as_ref().and_then(|r| r.more.rules.as_ref());
    rules.is_some_and(|rules| rules.environments.iter().any(|one| one.memory_named))
}

/// The registries that a server takes images from, as its report says.
fn registries(node: &Node) -> String {
    let rules = node.report.as_ref().and_then(|r| r.more.rules.as_ref());
    rules.map_or_else(String::new, |rules| rules.registries.join(", "))
}

pub(crate) fn add(scene: &Scene<'_>, typed: &Typed, wrong: &Wrong) -> Html {
    let all: Vec<&Node> = servers(scene).collect();
    let title = head(
        "Add app",
        html! { "Any image from a registry that the server allows." },
        html! {},
    );
    let Some(first) = all.first() else {
        return html! {
            (title)
            (note(Weight::Plain, "No server can take an app now", html! {
                p { "An app needs a server that is online and has an agent of this version." }
            }, go("Servers", Some(Icon::Server), "/servers", Look::Outlined)))
        };
    };
    let chosen = all
        .iter()
        .find(|node| node.name == typed.server)
        .unwrap_or(first);
    let said: Vec<String> = all
        .iter()
        .map(|node| node.report.as_ref().map_or("", |r| &r.os).to_owned())
        .collect();
    let list: Vec<(&str, &str, &str, bool)> = all
        .iter()
        .zip(&said)
        .map(|(node, os)| {
            let name = node.name.as_str();
            (name, name, os.as_str(), node.name == chosen.name)
        })
        .collect();
    let allowed: Vec<(&str, Html)> = all
        .iter()
        .map(|node| (node.name.as_str(), html! { (registries(node)) }))
        .collect();
    html! {
        (title)
        div class="split" {
            div {
                form method="post" action="/add-app" {
                    input type="hidden" name="csrf" value=(scene.csrf());
                    (field(html! { "Image" }, "image", &typed.image, "Such as nginx, or ghcr.io/example/app. The server finds the newest version and records its digest.", true, &wrong.image))
                    (field(html! { "Name" }, "name", &typed.name, "Lowercase letters, digits and hyphens.", true, &wrong.name))
                    (field(html! { "Port" }, "port", &typed.port, "Optional. The port the app listens on, when the image does not say it.", false, &wrong.port))
                    @if all.iter().any(|node| needs_memory(node)) || !typed.memory.is_empty() {
                        (field(html! { "Memory limit in MB" }, "memory", &typed.memory, "Optional. Some environments of your servers ask for it.", false, &wrong.memory))
                    }
                    @if !wrong.server.is_empty() { p class="err" role="alert" { (wrong.server) } }
                    (choose_one("Server", "server", &list))
                    div class="acts" { (submit(Act::Continue, Look::Main)) (go("Cancel", None, "/apps", Look::Plain)) }
                }
            }
            aside {
                (block("What happens next", html! {}, html! {
                    ol class="how" {
                        li { "StarWalk opens on this computer and asks the server about the image." }
                        li { "It shows what the app is and may do." }
                        li { "You approve it with your security key, and the server installs it." }
                    }
                }))
                (block("Permissions", html! {}, html! {
                    p class="mut" { "The app gets its own system user and its own network, nothing else." }
                    p class="mut" { "Apps that keep data in a folder cannot be added yet." }
                }))
                (block("Allowed registries", html! {}, facts(&allowed)))
            }
        }
    }
}

/// The page after the button. It goes on to the window by itself, and stays for whoever has none.
pub(crate) fn opens(
    scene: &Scene<'_>,
    what: &str,
    server: &str,
    back: &str,
    address: &str,
) -> Reply {
    let title = "Continue in StarWalk";
    scene.page_to(
        &Sheet {
            live: false,
            ..Sheet::live(title, "apps", &[("Apps", "/apps"), (title, "")])
        },
        html! {
            (head(title, html! { (what) "." }, html! {}))
            (note(
                Weight::Plain,
                "StarWalk opens on this computer",
                html! {
                    p { "It shows everything that you approve, and you approve it there with your security key. The link works once, within 5 minutes." }
                    p { "StarWalk knows a server by its key. If it does not know " (server) " yet, compare the key once:" }
                    (command(&format!("sw node pin {server}")))
                },
                html! {
                    (go("Open StarWalk", Some(Icon::Open), address, Look::Outlined))
                    (go("Back", None, back, Look::Plain))
                },
            ))
        },
        address,
    )
}

/// On the page of an app: what this person chose for it and has not approved yet.
pub(crate) fn unfinished(scene: &Scene<'_>, node: &str, app: &str) -> Html {
    let person = &scene.ctx.client.person;
    let list = if scene.writer {
        scene.ctx.app.people().changes(person, node, app)
    } else {
        Ok(None)
    };
    let held = match list {
        Ok(list) => list.is_some(),
        Err(why) => {
            scene.log(&format!("the changes: {why}"));
            false
        }
    };
    // The page of an app that is not there yet has no settings.
    let there = scene
        .apps()
        .iter()
        .any(|at| at.node.name == node && at.app.name == app);
    html! {
        @if held {
            (note(
                Weight::Warn,
                "You have changes that are not approved yet",
                html! { p { "Only you see them, and they do nothing until you approve them with your security key." } },
                html! {
                    form method="post" action=(format!("/apps/{node}/{app}/changes")) {
                        input type="hidden" name="csrf" value=(scene.csrf());
                        (submit(Act::Continue, Look::Outlined))
                        @if there { (go("Settings", None, &format!("/apps/{node}/{app}/settings"), Look::Plain)) }
                    }
                },
            ))
        }
    }
}
