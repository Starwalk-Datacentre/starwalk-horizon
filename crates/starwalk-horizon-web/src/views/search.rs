//! What a search found, and the question before an action (docs/ui-plan.md section 8).

use sw_store::{Role, State};
use sw_ui::page::{Sign, block, empty, face, found, head, many, state, thing, tile};
use sw_ui::press::{Act, Look, confirm, go, held};
use sw_ui::{Html, Icon, html};

use super::scene::{May, Placed, STOPS, Scene};
use super::{Node, address, role_word};

/// The longest text that is looked for, in characters.
const MOST_TEXT: usize = 60;
/// The most things of a kind that are listed.
const MOST: usize = 20;
/// The most names that the browser gets to suggest.
const MOST_NAMES: usize = 500;

/// What the first word may ask for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verb {
    Act(Act),
    Logs,
}

impl Verb {
    const ALL: [(&'static str, Verb); 6] = [
        ("restart", Verb::Act(Act::Restart)),
        ("start", Verb::Act(Act::Start)),
        ("stop", Verb::Act(Act::Stop)),
        ("lock", Verb::Act(Act::Lock)),
        ("logs", Verb::Logs),
        ("log", Verb::Logs),
    ];

    const fn word(self) -> &'static str {
        match self {
            Verb::Act(act) => act.word(),
            Verb::Logs => "Logs",
        }
    }

    /// As it is typed.
    const fn typed(self) -> &'static str {
        match self {
            Verb::Act(act) => act.verb(),
            Verb::Logs => "logs",
        }
    }

    const fn icon(self) -> Icon {
        match self {
            Verb::Act(act) => act.icon(),
            Verb::Logs => Icon::Logs,
        }
    }

    fn title(self, of: &str) -> String {
        match self {
            Verb::Act(act) => format!("{} {of}", act.word()),
            Verb::Logs => format!("Logs of {of}"),
        }
    }
}

/// What was typed: an action, a name or a part of one, and the server that `on` names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Asked {
    text: String,
    verb: Option<Verb>,
    rest: String,
    on: Option<String>,
}

impl Asked {
    pub(crate) fn read(typed: &str) -> Asked {
        let text: String = typed.trim().chars().take(MOST_TEXT).collect();
        let lower = text.to_lowercase();
        let mut words: Vec<&str> = lower.split_whitespace().collect();
        let verb = words
            .first()
            .and_then(|first| Verb::ALL.iter().find(|(word, _)| word == first))
            .map(|(_, verb)| *verb);
        if verb.is_some() {
            words.remove(0);
        }
        let on = match words.as_slice() {
            [_, .., "on", server] => Some((*server).to_owned()),
            _ => None,
        };
        if on.is_some() {
            words.truncate(words.len().saturating_sub(2));
        }
        Asked {
            rest: words.join(" "),
            text,
            verb,
            on,
        }
    }

    pub(crate) fn text(&self) -> &str {
        &self.text
    }

    fn here(&self, node: &str) -> bool {
        self.on.as_deref().is_none_or(|on| on == node)
    }
}

/// A person, as the search finds them. Only an Admin has any.
#[derive(Clone, Debug)]
pub(crate) struct User {
    pub name: String,
    pub role: Role,
    pub state: State,
}

/// How well something fits: its name, the beginning of it, a part of it, or something else that belongs to it.
fn rank(asked: &str, name: &str, others: &[&str]) -> Option<u8> {
    let name = name.to_lowercase();
    if name == asked {
        Some(0)
    } else if name.starts_with(asked) {
        Some(1)
    } else if name.contains(asked) {
        Some(2)
    } else {
        others
            .iter()
            .any(|other| other.to_lowercase().contains(asked))
            .then_some(3)
    }
}

/// What fits, the best first, and otherwise in the order it came.
fn fitting<T>(all: impl Iterator<Item = T>, how: impl Fn(&T) -> Option<u8>) -> Vec<T> {
    let mut list: Vec<(u8, T)> = all
        .filter_map(|one| how(&one).map(|rank| (rank, one)))
        .collect();
    list.sort_by_key(|(rank, _)| *rank);
    list.into_iter().map(|(_, one)| one).collect()
}

/// A page that a search finds by its words.
struct Page {
    word: &'static str,
    under: &'static str,
    to: String,
    icon: Icon,
    /// Other words for what is on it.
    also: &'static str,
}

fn pages(scene: &Scene<'_>) -> Vec<Page> {
    let page = |word, under, to: &str, icon, also| Page {
        word,
        under,
        to: to.to_owned(),
        icon,
        also,
    };
    let mut list = Vec::new();
    if scene.sees {
        list.push(page(
            "Overview",
            "",
            "/",
            Icon::Overview,
            "home needs attention",
        ));
        list.push(page("Apps", "", "/apps", Icon::Apps, "containers"));
        list.push(page(
            "Servers",
            "",
            "/servers",
            Icon::Server,
            "machines nodes policy rules",
        ));
    }
    if scene.writer && !scene.nodes.is_empty() {
        list.push(page(
            "Add app",
            "",
            "/add-app",
            Icon::Plus,
            "new container image install deploy",
        ));
    }
    list.push(page(
        "Activity",
        "",
        "/activity",
        Icon::Activity,
        "history receipts audit events",
    ));
    if !scene.sees {
        list.push(page("Policy", "", "/policy", Icon::Shield, "rules"));
    }
    if scene.admin {
        list.push(page(
            "Add server",
            "",
            "/add-server",
            Icon::Plus,
            "new machine node",
        ));
        list.push(page("Users", "", "/users", Icon::Users, "people roles"));
        list.push(page(
            "Invite user",
            "",
            "/invite-user",
            Icon::Plus,
            "new add person people",
        ));
        list.push(page(
            "General",
            "Settings",
            "/settings",
            Icon::Sliders,
            "settings session sign-in time",
        ));
        list.push(page(
            "Certificates",
            "Settings",
            "/settings/certificates",
            Icon::Shield,
            "settings tls mtls expiry",
        ));
        list.push(page(
            "Instance",
            "Settings",
            "/settings/instance",
            Icon::Server,
            "settings version backup",
        ));
    }
    let own = format!("/users/{}", scene.ctx.client.person);
    list.push(page(
        "Security keys and access",
        "Your account",
        &own,
        Icon::Key,
        "password certificate",
    ));
    if scene.writer {
        list.push(page(
            "Add security key",
            "Your account",
            "/keys/add",
            Icon::Key,
            "new",
        ));
    }
    list.push(page(
        "Renew access",
        "Your account",
        "/renew",
        Icon::Refresh,
        "certificate expires",
    ));
    list
}

/// The names for the browser to suggest.
pub(crate) fn suggested(scene: &Scene<'_>, users: &[User]) -> Vec<String> {
    let mut names: Vec<String> = scene
        .apps()
        .iter()
        .map(|at| at.app.name.clone())
        .chain(scene.nodes.iter().map(|node| node.name.clone()))
        .chain(users.iter().map(|user| user.name.clone()))
        .collect();
    names.sort();
    names.dedup();
    names.truncate(MOST_NAMES);
    names
}

/// Whether an app is one that a start would start. The others can be stopped and restarted.
fn stopped(at: Placed<'_>) -> bool {
    matches!(at.app.state.as_str(), "stopped" | "done")
}

/// A list with its first link in focus, so that Enter opens it.
struct List {
    first: bool,
}

impl List {
    fn row(&mut self, mark: Html, name: &str, under: &str, right: Html, to: &str) -> Html {
        let first = std::mem::replace(&mut self.first, false);
        found(mark, name, under, right, to, first)
    }
}

fn more(all: usize) -> Html {
    html! { @if all > MOST { p class="mut" { "And " (all - MOST) " more. Type more of the name." } } }
}

/// The address of the question about one app, or one server.
fn question(verb: Verb, name: &str, on: Option<&str>) -> String {
    let mut words = format!("{} {name}", verb.typed());
    if let Some(on) = on {
        words.push_str(" on ");
        words.push_str(on);
    }
    address("/search", &[("q", words)])
}

/// The app itself, or for its log the page that shows it.
fn leads_to(verb: Verb, at: Placed<'_>) -> String {
    match verb {
        Verb::Logs => format!("{}/logs", at.address()),
        Verb::Act(_) => question(verb, &at.app.name, Some(&at.node.name)),
    }
}

/// The page that asks before it acts.
struct Question<'a> {
    act: Act,
    /// What it acts on, and its page.
    of: &'a str,
    to: &'a str,
    mark: Html,
    pill: Html,
    facts: Html,
    /// What will happen, or why nothing can.
    says: String,
    may: bool,
}

fn ask(scene: &Scene<'_>, q: Question<'_>, ours: bool) -> Html {
    let title = format!("{} {}?", q.act.word(), q.of);
    let form = scene.form(q.to, "");
    html! {
        (thing(q.mark, &title, q.pill, q.facts, html! {}))
        p class="sure" { (q.says) }
        div class="acts" {
            @if q.may { (confirm(q.act, &form, ours)) } @else { (held(q.act, Look::Outlined, q.of, &q.says)) }
            (go(&format!("Open {}", q.of), None, q.to, Look::Plain))
            @if q.may && ours { span class="enter" { "Press Enter to confirm." } }
        }
    }
}

fn ask_app(scene: &Scene<'_>, at: Placed<'_>, act: Act, ours: bool) -> Html {
    let (app, node) = (&at.app.name, &at.node.name);
    let (may, says) = match scene.may(at, act) {
        May::Never if at.node.report.as_ref().is_some_and(|r| r.outdated) => (
            false,
            format!("{node} has an outdated agent, which takes no actions. Update it first."),
        ),
        May::Never => (
            false,
            format!(
                "The policy of {node} does not allow Horizon to {} {app}. Root can change it on the server.",
                act.verb()
            ),
        ),
        May::NotNow(why) => (false, format!("{why}.")),
        May::Yes => match (act, stopped(at)) {
            (Act::Start, false) => (
                false,
                format!("{app} is not stopped, so there is nothing to start."),
            ),
            (Act::Restart, true) => (false, format!("{app} is stopped. Start it instead.")),
            (Act::Stop, true) => (false, format!("{app} is stopped already.")),
            (Act::Restart, false) => (
                true,
                "It is offline for a moment. Its data is kept.".to_owned(),
            ),
            (Act::Stop, false) => (true, STOPS.to_owned()),
            _ => (
                true,
                "It starts with the version and the settings it had.".to_owned(),
            ),
        },
    };
    ask(
        scene,
        Question {
            act,
            of: app,
            to: &at.address(),
            mark: scene.app_tile(at, true),
            pill: scene.app(at).pill(),
            facts: html! { "On " (node) ", " (at.app.environment) },
            says,
            may,
        },
        ours,
    )
}

fn ask_lock(scene: &Scene<'_>, node: &Node, ours: bool) -> Html {
    let more = node.report.as_ref().map(|r| &r.more);
    let (may, says) = match scene.may_lock(node) {
        May::Yes => (true, Scene::locks(node)),
        May::NotNow(why) => (false, format!("{why}.")),
        May::Never if more.is_some_and(|more| more.locked.is_some()) => {
            (false, format!("{} is locked already.", node.name))
        }
        May::Never => (
            false,
            format!("{} cannot be locked from Horizon.", node.name),
        ),
    };
    let apps = node.report.as_ref().map_or(0, |r| r.apps.len());
    ask(
        scene,
        Question {
            act: Act::Lock,
            of: &node.name,
            to: &format!("/servers/{}", node.name),
            mark: scene.server_tile(node, true),
            pill: scene.server(node).pill(),
            facts: html! { (many(apps, "app")) },
            says,
            may,
        },
        ours,
    )
}

/// The apps or servers that an action can be done with, to choose from.
fn choices(
    scene: &Scene<'_>,
    asked: &Asked,
    verb: Verb,
    apps: &[Placed<'_>],
    servers: &[&Node],
    ours: bool,
) -> Html {
    let all = apps.len() + servers.len();
    let kind = if verb == Verb::Act(Act::Lock) {
        "server"
    } else {
        "app"
    };
    let mut list = List {
        first: ours && !asked.rest.is_empty(),
    };
    let example = apps
        .first()
        .map(|at| &at.app.name)
        .or(servers.first().map(|node| &node.name));
    html! {
        (head(verb.word(), html! {
            @if asked.rest.is_empty() {
                "Select " @if kind == "app" { "an app" } @else { "a server" }
                @if let Some(name) = example { ", or type its name: “" (verb.typed()) " " (name) "”" } "."
            } @else {
                (many(all, "match").replace("matchs", "matches")) " for “" (asked.rest) "”."
            }
        }, html! {}))
        @if all == 0 { (empty(&format!("No {kind} to {}", if verb == Verb::Logs { "read" } else { verb.typed() }), html! {})) }
        @for at in apps.iter().take(MOST) {
            (list.row(scene.app_tile(*at, false), &verb.title(&at.app.name), &format!("on {}", at.node.name), scene.app(*at).cell(), &leads_to(verb, *at)))
        }
        @for node in servers.iter().take(MOST) {
            (list.row(scene.server_tile(node, false), &verb.title(&node.name), "", scene.server(node).cell(), &question(verb, &node.name, None)))
        }
        (more(all))
    }
}

/// The first page of the search: what one can type.
fn start(scene: &Scene<'_>) -> Html {
    let apps = scene.apps();
    let name = apps
        .iter()
        .find(|at| !stopped(**at))
        .map(|at| at.app.name.as_str());
    let mut list = List { first: false };
    html! {
        (head("Search", html! {
            @if scene.admin { "Finds apps, servers, users and pages." } @else if scene.sees { "Finds apps, servers and pages." } @else { "Finds pages." }
        }, html! {}))
        @if let (true, Some(name)) = (scene.writer, name) {
            (block("Commands", html! {}, html! {
                @for verb in [Verb::Act(Act::Restart), Verb::Act(Act::Stop), Verb::Act(Act::Start), Verb::Logs, Verb::Act(Act::Lock)] {
                    @let of = match verb {
                        Verb::Act(Act::Lock) => scene.nodes.first().map_or("", |node| &node.name),
                        Verb::Act(Act::Start) => apps.iter().find(|at| stopped(**at)).map_or(name, |at| &at.app.name),
                        _ => name,
                    };
                    (list.row(tile(verb.icon(), false), verb.word(), &format!("{} {of}", verb.typed()), html! {}, &address("/search", &[("q", verb.typed().to_owned())])))
                }
            }))
        }
    }
}

/// Everything that fits.
fn results(
    scene: &Scene<'_>,
    users: &[User],
    asked: &Asked,
    text: &str,
    ours: bool,
) -> (Html, bool) {
    let apps = fitting(
        scene
            .apps()
            .into_iter()
            .filter(|at| asked.here(&at.node.name)),
        |at| {
            let image = at.app.image.as_ref().map_or("", |image| &image.path);
            rank(
                text,
                &at.app.name,
                &[&at.app.environment, image, &at.node.name],
            )
        },
    );
    let servers = fitting(scene.nodes.iter(), |node| {
        let system = node.report.as_ref().map_or("", |r| &r.os);
        rank(text, &node.name, &[system])
    });
    let users = fitting(users.iter(), |user| {
        rank(text, &user.name, &[role_word(user.role)])
    });
    let pages: Vec<Page> = pages(scene)
        .into_iter()
        .filter(|page| {
            let words = format!("{} {}", page.word, page.also).to_lowercase();
            text.split(' ').all(|word| words.contains(word))
        })
        .collect();
    let all = apps.len() + servers.len() + users.len() + pages.len();
    let mut list = List { first: ours };
    // What fits by its own name comes before what only belongs to it, as the apps of a server do.
    let best = |names: Option<&String>| names.and_then(|name| rank(text, name, &[])).unwrap_or(3);
    let servers_first =
        best(servers.first().map(|node| &node.name)) < best(apps.first().map(|at| &at.app.name));
    let of_servers = |list: &mut List| {
        html! { @if !servers.is_empty() { (block("Servers", html! {}, html! {
            @for node in servers.iter().take(MOST) {
                @let apps = node.report.as_ref().map_or(0, |r| r.apps.len());
                (list.row(scene.server_tile(node, false), &node.name, &many(apps, "app"), scene.server(node).cell(), &format!("/servers/{}", node.name)))
            }
            (more(servers.len()))
        })) } }
    };
    let body = html! {
        (head("Search", html! {
            @if all == 0 { "No results for “" (asked.text) "”." } @else { (many(all, "result")) " for “" (asked.text) "”." }
        }, html! {}))
        @if servers_first { (of_servers(&mut list)) }
        @if !apps.is_empty() { (block("Apps", html! {}, html! {
            @for at in apps.iter().take(MOST) {
                (list.row(scene.app_tile(*at, false), &at.app.name, &format!("on {}, {}", at.node.name, at.app.environment), scene.app(*at).cell(), &at.address()))
            }
            (more(apps.len()))
        })) }
        @if !servers_first { (of_servers(&mut list)) }
        @if !users.is_empty() { (block("Users", html! {}, html! {
            @for user in users.iter().take(MOST) {
                @let right = match user.state {
                    State::Active => html! {},
                    State::Pending => state(Sign::Warn, "Invited"),
                    State::Revoked => state(Sign::Off, "Revoked"),
                };
                (list.row(face(&user.name), &user.name, role_word(user.role), right, &format!("/users/{}", user.name)))
            }
            (more(users.len()))
        })) }
        @if !pages.is_empty() { (block("Pages", html! {}, html! {
            @for page in &pages { (list.row(tile(page.icon, false), page.word, page.under, html! {}, &page.to)) }
        })) }
        @if all == 0 && scene.sees {
            (empty("Nothing has this name", html! { p { "The search covers names, environments, images and the pages of Horizon." } }))
        }
    };
    (body, all > 0)
}

/// The page, and whether something on it has the focus in place of the field.
pub(crate) fn view(scene: &Scene<'_>, users: &[User], asked: &Asked, ours: bool) -> (Html, bool) {
    if asked.text.is_empty() {
        return (start(scene), false);
    }
    let verb = asked.verb.filter(|_| scene.writer);
    let Some(verb) = verb else {
        // For who may not act, the words of a command are only words, so the name alone is looked for.
        let text = match (asked.verb, asked.rest.as_str()) {
            (Some(_), "") => asked.text.to_lowercase(),
            _ => asked.rest.clone(),
        };
        return results(scene, users, asked, &text, ours);
    };
    let by_name = |name: &str| {
        if asked.rest.is_empty() {
            Some(0)
        } else {
            rank(&asked.rest, name, &[])
        }
    };
    if verb == Verb::Act(Act::Lock) {
        let mut servers = fitting(scene.nodes.iter(), |node| by_name(&node.name));
        if let Some(same) = servers.iter().position(|node| node.name == asked.rest) {
            servers = vec![servers.swap_remove(same)];
        }
        if let ([one], false) = (servers.as_slice(), asked.rest.is_empty()) {
            return (
                ask_lock(scene, one, ours),
                ours && scene.may_lock(one) == May::Yes,
            );
        }
        servers.retain(|node| scene.may_lock(node) == May::Yes);
        if !servers.is_empty() || asked.rest.is_empty() {
            return (
                choices(scene, asked, verb, &[], &servers, ours),
                ours && !asked.rest.is_empty(),
            );
        }
        return results(scene, users, asked, &asked.rest, ours);
    }
    let mut apps = fitting(
        scene
            .apps()
            .into_iter()
            .filter(|at| asked.here(&at.node.name)),
        |at| by_name(&at.app.name),
    );
    if apps.iter().any(|at| at.app.name == asked.rest) {
        apps.retain(|at| at.app.name == asked.rest);
    }
    if let (Verb::Act(act), [one], false) = (verb, apps.as_slice(), asked.rest.is_empty()) {
        let ready = scene.may(*one, act) == May::Yes && stopped(*one) == (act == Act::Start);
        return (ask_app(scene, *one, act, ours), ours && ready);
    }
    if let Verb::Act(act) = verb {
        apps.retain(|at| scene.may(*at, act) == May::Yes && stopped(*at) == (act == Act::Start));
    }
    if !apps.is_empty() || asked.rest.is_empty() {
        return (
            choices(scene, asked, verb, &apps, &[], ours),
            ours && !asked.rest.is_empty(),
        );
    }
    results(scene, users, asked, &asked.rest, ours)
}

#[cfg(test)]
mod tests {
    use super::{Act, Asked, MOST_TEXT, Verb, rank};

    #[test]
    fn a_command_is_a_verb_a_name_and_a_server() {
        let read = |typed: &str| {
            let asked = Asked::read(typed);
            (asked.verb, asked.rest, asked.on)
        };
        let restart = Some(Verb::Act(Act::Restart));
        let on = Some("web-1".to_owned());
        assert_eq!(
            read("  Restart  Photos "),
            (restart, "photos".to_owned(), None)
        );
        assert_eq!(
            read("restart photos on web-1"),
            (restart, "photos".to_owned(), on.clone())
        );
        assert_eq!(read("photos on web-1"), (None, "photos".to_owned(), on));
        // An app may have such a name.
        assert_eq!(read("restart on"), (restart, "on".to_owned(), None));
        assert_eq!(read("on web-1"), (None, "on web-1".to_owned(), None));
        assert_eq!(
            read("log shop"),
            (Some(Verb::Logs), "shop".to_owned(), None)
        );
        assert_eq!(read("restarting"), (None, "restarting".to_owned(), None));
        assert_eq!(read(""), (None, String::new(), None));
        assert_eq!(
            Asked::read(&"ä".repeat(500)).text().chars().count(),
            MOST_TEXT
        );
    }

    #[test]
    fn a_name_fits_better_than_anything_else() {
        assert_eq!(rank("shop", "shop", &[]), Some(0));
        assert_eq!(rank("sh", "shop", &["sh"]), Some(1));
        assert_eq!(rank("op", "shop", &[]), Some(2));
        assert_eq!(rank("redis", "shop", &["library/Redis"]), Some(3));
        assert_eq!(rank("redis", "shop", &[]), None);
    }
}
