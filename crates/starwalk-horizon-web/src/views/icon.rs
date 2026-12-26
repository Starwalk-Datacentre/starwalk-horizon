//! The page where the icon of an app or of a server is chosen: a search over every library, what fits this app, then
//! the libraries (docs/ui-plan.md section 5). A press takes the icon at once.

use sw_horizon::form::Form;
use sw_ui::library::{self, Library, Picture};
use sw_ui::page::{block, choose, empty, field, grouped, hidden, pick, view_all};
use sw_ui::press::{self, Act, Look, go, press, submit};
use sw_ui::{Html, Icon, html, icon};

use super::Node;
use super::scene::{Placed, Scene};
use crate::icons::Of;

/// The icons that one page shows of a library, and of each library for a search over all of them.
const MOST_ICONS: usize = 160;
const MOST_EACH: usize = 40;
/// The longest search.
const LONGEST: usize = 40;

/// What the address asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Asked {
    text: String,
    library: Option<Library>,
    /// From 1.
    page: usize,
}

impl Asked {
    pub(crate) fn read(query: &Form) -> Asked {
        Asked {
            text: query.get("q").trim().chars().take(LONGEST).collect(),
            library: Library::of(query.get("set")),
            page: query.get("page").parse().unwrap_or(1).clamp(1, 1000),
        }
    }

    fn values(&self) -> Vec<(&'static str, String)> {
        let mut list = Vec::new();
        if !self.text.is_empty() {
            list.push(("q", self.text.clone()));
        }
        if let Some(library) = self.library {
            list.push(("set", library.as_str().to_owned()));
        }
        if self.page > 1 {
            list.push(("page", self.page.to_string()));
        }
        list
    }

    pub(crate) fn address(&self, page: &str) -> String {
        super::address(page, &self.values())
    }

    /// The same search in another library, or on another page of it.
    fn of(&self, library: Option<Library>, page: usize) -> Asked {
        Asked {
            text: self.text.clone(),
            library,
            page,
        }
    }
}

const fn word(library: Library) -> &'static str {
    match library {
        Library::Logos => "Logos",
        Library::Symbols => "Symbols",
        Library::StarWalk => "StarWalk",
        Library::Letters => "Letters",
    }
}

const fn source(library: Library) -> &'static str {
    match library {
        Library::Logos => "From Simple Icons",
        Library::Symbols => "From Lucide",
        Library::StarWalk => "Drawn for StarWalk",
        Library::Letters => "",
    }
}

/// What an icon is, and how it came here.
fn about(now: Option<&Picture>, chosen: bool, server: bool) -> String {
    let Some(now) = now else {
        return "The system of this server is not known yet".to_owned();
    };
    let how = if chosen {
        "selected manually"
    } else if server {
        "matched from the operating system"
    } else if now.library() == Library::Logos {
        "matched from the image name"
    } else {
        "matched from the app name"
    };
    format!("{}, {how}", now.full_title())
}

/// Everything that a grid of icons is sent with.
struct Grid<'a> {
    form: press::Form<'a>,
    asked: &'a Asked,
    now: Option<&'a Picture>,
}

impl Grid<'_> {
    fn draw(&self, list: &[Picture]) -> Html {
        html! {
            form class="icons" method="post" action=(self.form.to) {
                (hidden(&self.form))
                @for (key, value) in self.asked.values() { input type="hidden" name=(key) value=(value); }
                @for which in list { (pick(which, self.now == Some(which))) }
            }
        }
    }
}

/// The page. `placed` is the app, when it is not for the server itself.
pub(crate) fn page(
    scene: &Scene<'_>,
    of: Of<'_>,
    node: &Node,
    placed: Option<Placed<'_>>,
    asked: &Asked,
) -> Html {
    let back = of.address();
    let here = format!("{back}/icon");
    let (now, chosen, mark) = match placed {
        Some(at) => {
            let (now, chosen) = scene.app_picture(at);
            (Some(now), chosen, scene.app_tile(at, true))
        }
        None => {
            let (now, chosen) = scene.server_picture(node);
            (now, chosen, scene.server_tile(node, true))
        }
    };
    let form = press::Form {
        to: &here,
        csrf: scene.csrf(),
        back: "",
    };
    let grid = Grid {
        form,
        asked,
        now: now.as_ref(),
    };
    let to = |library, page| asked.of(library, page).address(&here);
    let found = |library| library::find(library, &asked.text);
    let sets = [Library::Logos, Library::Symbols, Library::StarWalk]
        .map(|library| (library, found(library)));
    let every: usize = sets.iter().map(|(_, list)| list.len()).sum();
    let mut choices = vec![("All", Some(every), to(None, 1), asked.library.is_none())];
    choices.extend(sets.iter().map(|(library, list)| {
        (
            word(*library),
            Some(list.len()),
            to(Some(*library), 1),
            asked.library == Some(*library),
        )
    }));
    choices.push((
        word(Library::Letters),
        None,
        format!("{here}?set=letters"),
        asked.library == Some(Library::Letters),
    ));
    let body = match asked.library {
        Some(Library::Letters) => letters(&form, now.as_ref(), of.name()),
        Some(library) => sets
            .iter()
            .find(|(held, list)| *held == library && !list.is_empty())
            .map_or_else(
                || nothing(&asked.text, Some(&to(None, 1)), &here),
                |(_, list)| one_set(&grid, library, list, &to),
            ),
        None if !asked.text.is_empty() && every == 0 => nothing(&asked.text, None, &here),
        None if !asked.text.is_empty() => html! {
            @for (library, list) in sets.iter().filter(|(_, list)| !list.is_empty()) {
                (block(word(*library), html! {
                    @if list.len() > MOST_EACH { (view_all(&to(Some(*library), 1), word(*library))) }
                    @else { small { (source(*library)) } }
                }, grid.draw(list.get(..MOST_EACH).unwrap_or(list))))
            }
        },
        None => html! {
            (block("Suggested", html! {}, grid.draw(&suggested(of, node, placed))))
            (block("Popular logos", view_all(&to(Some(Library::Logos), 1), "logos"), grid.draw(&library::popular(placed.is_none()))))
        },
    };
    html! {
        header class="head thing" {
            div {
                (mark)
                div { h1 { "Icon" } p { (about(now.as_ref(), chosen, placed.is_none())) ". No approval needed." } }
            }
            div class="acts" {
                @if chosen { (press(Act::Automatic, Look::Plain, &form, "")) }
                (go("Done", None, &back, Look::Main))
            }
        }
        div class="tools" {
            form class="find" method="get" action=(here) role="search" {
                (icon(Icon::Search))
                input type="search" name="q" value=(asked.text) placeholder="Search icons" aria-label="Search icons" maxlength=(LONGEST) autocomplete="off" autocapitalize="off" spellcheck="false";
                @if let Some(library) = asked.library.filter(|library| *library != Library::Letters) {
                    input type="hidden" name="set" value=(library.as_str());
                }
            }
            (choose("Icon sets", &choices))
        }
        (body)
    }
}

fn suggested(of: Of<'_>, node: &Node, placed: Option<Placed<'_>>) -> Vec<Picture> {
    let Some(at) = placed else {
        let system = node.report.as_ref().map_or("", |report| &report.os);
        return library::suggest_server(of.name(), system);
    };
    // Its main container first.
    let main = at.app.image.iter();
    let images: Vec<(&str, &str)> = main
        .map(|image| (image.registry.as_str(), image.path.as_str()))
        .chain(
            at.app
                .containers
                .iter()
                .filter_map(|part| part.image.split_once('/')),
        )
        .collect();
    library::suggest_app(of.name(), &images)
}

/// One library, a page at a time.
fn one_set(
    grid: &Grid<'_>,
    library: Library,
    list: &[Picture],
    to: &dyn Fn(Option<Library>, usize) -> String,
) -> Html {
    let pages = list.len().div_ceil(MOST_ICONS);
    let page = grid.asked.page.min(pages);
    let from = page.saturating_sub(1).saturating_mul(MOST_ICONS);
    let until = from.saturating_add(MOST_ICONS).min(list.len());
    let step = |word, page| go(word, None, &to(Some(library), page), Look::Outlined);
    html! {
        (block(word(library), html! { small { (source(library)) } }, grid.draw(list.get(from..until).unwrap_or(&[]))))
        @if pages > 1 {
            nav class="pages" aria-label="Pages" {
                @if page > 1 { (step("Previous", page - 1)) }
                span { (number(from + 1)) " to " (number(until)) " of " (number(list.len())) }
                @if page < pages { (step("Next", page + 1)) }
            }
        }
    }
}

fn number(of: usize) -> String {
    grouped(u64::try_from(of).unwrap_or(u64::MAX))
}

fn letters(form: &press::Form<'_>, now: Option<&Picture>, name: &str) -> Html {
    let own = Picture::letters(name);
    let now = now.filter(|now| now.library() == Library::Letters);
    block(
        "Letters",
        html! {},
        html! {
            form class="letters" method="post" action=(form.to) {
                (hidden(form))
                input type="hidden" name="set" value=(Library::Letters.as_str());
                (field(html! { "One or two letters or digits" }, "letters", now.unwrap_or(&own).name(), "", true, ""))
                (submit(Act::Apply, Look::Outlined))
            }
        },
    )
}

fn nothing(text: &str, all: Option<&str>, here: &str) -> Html {
    empty(
        &format!("No icons found for “{text}”"),
        html! {
            p { "Try the name of the app, or a word such as “camera”." }
            div class="acts" {
                @if let Some(all) = all { (go("Search all icons", None, all, Look::Outlined)) }
                (go("Use letters", None, &format!("{here}?set=letters"), Look::Outlined))
            }
        },
    )
}
