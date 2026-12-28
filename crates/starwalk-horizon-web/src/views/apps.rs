//! The list of all apps (docs/ui-plan.md section 8.2).

use sw_docs::v2::Action;
use sw_form::Form;
use sw_text::Scalar;
use sw_ui::chart::spark;
use sw_ui::page::{Sign, Weight, choose, empty, head, many, note};
use sw_ui::press::{Act, Look, adds, go};
use sw_ui::{Html, Icon, html, icon};

use super::requests::Standing;
use super::scene::{Placed, Scene};
use super::{load, size};

/// Which apps the list shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Show {
    #[default]
    All,
    Attention,
    Stopped,
}

impl Show {
    const ALL: [Show; 3] = [Show::All, Show::Attention, Show::Stopped];

    const fn word(self) -> &'static str {
        match self {
            Show::All => "all",
            Show::Attention => "attention",
            Show::Stopped => "stopped",
        }
    }

    const fn label(self) -> &'static str {
        match self {
            Show::All => "All",
            Show::Attention => "Needs attention",
            Show::Stopped => "Stopped",
        }
    }

    const fn has(self, sign: Sign) -> bool {
        match self {
            Show::All => true,
            Show::Attention => matches!(sign, Sign::Bad | Sign::Ill | Sign::Unknown),
            Show::Stopped => matches!(sign, Sign::Off),
        }
    }
}

/// What the list is sorted by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Column {
    Name,
    State,
    Version,
    Server,
    Cpu,
    Memory,
}

impl Column {
    /// The word in the address, the title, its class, and whether the largest comes first.
    const ALL: [(Column, &'static str, &'static str, &'static str, bool); 6] = [
        (Column::Name, "name", "Name", "c-name", false),
        (Column::State, "state", "Status", "c-state", false),
        (Column::Version, "version", "Version", "c-version", false),
        (Column::Server, "server", "Server", "c-server", false),
        (Column::Cpu, "cpu", "CPU", "c-cpu", true),
        (Column::Memory, "memory", "Memory", "c-mem", true),
    ];

    fn word(self) -> &'static str {
        Column::ALL
            .iter()
            .find(|column| column.0 == self)
            .map_or("name", |column| column.1)
    }
}

/// What the address of the list asks for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Filter {
    show: Show,
    server: Option<String>,
    /// The column, and whether the largest comes first. Without one, what is wrong comes first.
    sort: Option<(Column, bool)>,
}

impl Filter {
    /// Only words that are known are taken, so an address made from it holds nothing else.
    pub(crate) fn read(query: &Form) -> Filter {
        let sort = query.get("sort");
        let (word, down) = sort.strip_prefix('-').map_or((sort, false), |w| (w, true));
        let server = query.get("server");
        Filter {
            show: Show::ALL
                .into_iter()
                .find(|show| show.word() == query.get("show"))
                .unwrap_or_default(),
            server: Scalar::Name
                .parse(server)
                .is_ok()
                .then(|| server.to_owned()),
            sort: Column::ALL
                .iter()
                .find(|column| column.1 == word)
                .map(|column| (column.0, down)),
        }
    }

    pub(crate) fn of(query: &str) -> Filter {
        Form::parse(query.as_bytes())
            .map(|form| Filter::read(&form))
            .unwrap_or_default()
    }

    fn query(&self) -> String {
        let mut parts = Vec::new();
        if self.show != Show::All {
            parts.push(format!("show={}", self.show.word()));
        }
        if let Some(server) = &self.server {
            parts.push(format!("server={server}"));
        }
        if let Some((column, down)) = self.sort {
            parts.push(format!(
                "sort={}{}",
                if down { "-" } else { "" },
                column.word()
            ));
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("?{}", parts.join("&"))
        }
    }

    pub(crate) fn address(&self) -> String {
        format!("/apps{}", self.query())
    }

    /// The word that leads back here after a press.
    fn back(&self) -> String {
        format!("apps{}", self.query())
    }

    fn with(&self, change: impl FnOnce(&mut Filter)) -> String {
        let mut next = self.clone();
        change(&mut next);
        next.address()
    }
}

/// The place of an app when nothing else is asked: what is down, what is unhealthy, the rest.
const fn urgency(sign: Sign) -> u8 {
    match sign {
        Sign::Bad => 0,
        Sign::Ill => 1,
        _ => 2,
    }
}

fn sort(list: &mut [(Placed<'_>, Sign)], by: Option<(Column, bool)>) {
    // By name first, so that what is alike stays in that order.
    list.sort_by(|(a, _), (b, _)| (&a.app.name, &a.node.name).cmp(&(&b.app.name, &b.node.name)));
    let Some((column, down)) = by else {
        list.sort_by_key(|(_, sign)| urgency(*sign));
        return;
    };
    match column {
        Column::Name => {}
        Column::State => list.sort_by_key(|(_, sign)| (urgency(*sign), sign.class())),
        Column::Version => list.sort_by_cached_key(|(at, _)| at.app.version()),
        Column::Server => list.sort_by(|(a, _), (b, _)| a.node.name.cmp(&b.node.name)),
        Column::Cpu => list.sort_by_key(|(at, _)| at.app.cpu()),
        Column::Memory => list.sort_by_key(|(at, _)| at.app.memory_mb()),
    }
    if down {
        list.reverse();
    }
}

/// What can be done with an app from its row. The places stay the same, so that a row does not jump.
fn acts(scene: &Scene<'_>, at: Placed<'_>, back: &str) -> Html {
    let gone = || html! { span class="ib gone" {} };
    let up = !matches!(at.app.state.as_str(), "stopped" | "done");
    let first = if up { Act::Restart } else { Act::Start };
    html! {
        div {
            @if let Some(logs) = scene.logs(at, Look::Row) { (logs) }
            (scene.button(at, first, Look::Row, back).unwrap_or_else(gone))
            @if up { (scene.button(at, Act::Stop, Look::Row, back).unwrap_or_else(gone)) } @else { (gone()) }
        }
    }
}

fn row(scene: &Scene<'_>, at: Placed<'_>, back: &str) -> Html {
    let (node, app) = (at.node, at.app);
    let is = scene.app(at);
    let live = node.reporting(scene.now) && !matches!(is.sign, Sign::Off);
    // 0.1.0 does not measure its apps.
    let measured = live && node.report.as_ref().is_some_and(|r| !r.outdated);
    let locked = node
        .report
        .as_ref()
        .is_some_and(|r| r.more.locked.is_some());
    html! {
        tr role="row" class=(format!("row {}", is.sign.class())) {
            th role="rowheader" scope="row" class="c-name" {
                a href=(at.address()) {
                    (scene.app_tile(at, false))
                    span { b { (app.name) } small { (app.environment) } }
                }
            }
            td role="cell" class="c-state" { (is.cell()) }
            td role="cell" class="c-version" { code { (app.version()) } }
            td role="cell" class="c-server" {
                a href=(format!("/servers/{}", node.name)) { (node.name) }
                @if locked { small class="warn" { "locked" } }
            }
            td role="cell" class="c-cpu" {
                @if measured { (spark(&scene.recent(&node.name, Some(&app.name)), 200)) span { (load(app.cpu())) } }
            }
            td role="cell" class="c-mem" { @if measured { (size(app.memory_mb())) } }
            td role="cell" class="c-acts" { (acts(scene, at, back)) }
        }
    }
}

fn title(filter: &Filter, column: &(Column, &str, &str, &str, bool)) -> Html {
    let (which, _, word, class, largest) = *column;
    let now = filter.sort.filter(|(sorted, _)| *sorted == which);
    // The first press sorts, the second turns it round, the third takes it away.
    let next = match now {
        None => Some((which, largest)),
        Some((_, down)) if down == largest => Some((which, !largest)),
        Some(_) => None,
    };
    html! {
        th role="columnheader" scope="col" class=(class)
            aria-sort=[now.map(|(_, down)| if down { "descending" } else { "ascending" })] {
            a href=(filter.with(|f| f.sort = next)) {
                (word)
                @if let Some((_, down)) = now { (icon(if down { Icon::Down } else { Icon::Up })) }
            }
        }
    }
}

/// The table alone.
fn table(scene: &Scene<'_>, list: &[(Placed<'_>, Sign)], filter: &Filter) -> Html {
    let back = filter.back();
    html! {
        table class="tbl" role="table" {
            thead role="rowgroup" { tr role="row" {
                @for column in &Column::ALL { (title(filter, column)) }
                th role="columnheader" class="c-acts" { span class="hid" { "Actions" } }
            } }
            tbody role="rowgroup" { @for (at, _) in list { (row(scene, *at, &back)) } }
        }
    }
}

/// The apps that are not there yet: somebody asked for them, or their server installs them now.
fn coming(scene: &Scene<'_>) -> Html {
    html! {
        @for (app, request) in scene.coming() {
            @let node = &request.node;
            @let to = scene.place(node, Some(app));
            @let (title, words) = match request.standing {
                Standing::Sent if !scene.answers(node) => (format!("{app} waits for {node}"), format!("{node} is offline. It installs {app} when it is back.")),
                Standing::Sent => (format!("{app} is being installed"), format!("{node} gets the image and starts it.")),
                Standing::Unsigned | Standing::Refused(_) => (format!("{app} is not approved yet"), format!("{} wants to add it to {node}.", request.by)),
            };
            (note(Weight::Plain, &title, html! { p { (words) } }, go("Open", None, &to, Look::Outlined)))
        }
    }
}

pub(crate) fn list(scene: &Scene<'_>, filter: &Filter) -> Html {
    let all: Vec<(Placed<'_>, Sign)> = scene
        .apps()
        .into_iter()
        .map(|at| (at, scene.app(at).sign))
        .collect();
    let servers = scene
        .nodes
        .iter()
        .filter(|n| n.report.as_ref().is_some_and(|r| !r.apps.is_empty()))
        .count();
    let facts = html! {
        @if scene.nodes.is_empty() { "No apps yet. Add a server first, apps run on it." }
        @else if all.is_empty() { "No server reports an app." }
        @else { (many(all.len(), "app")) " on " (many(servers, "server")) "." }
    };
    let add = html! {
        @if scene.nodes.is_empty() && scene.admin { (go("Add server", Some(Icon::Server), "/add-server", Look::Main)) }
        @if !scene.nodes.is_empty() && scene.writer { (adds("Add app", "/add-app", Look::Main)) }
    };
    let coming = coming(scene);
    if all.is_empty() {
        return html! {
            (head("Apps", facts, add))
            (coming)
            @if scene.coming().next().is_none() { (empty("No apps yet", html! { p { "An app is listed here as soon as its server reports it." } })) }
        };
    }
    let here: Vec<(Placed<'_>, Sign)> = all
        .into_iter()
        .filter(|(at, _)| filter.server.as_ref().is_none_or(|s| *s == at.node.name))
        .collect();
    let shows: Vec<_> = Show::ALL
        .into_iter()
        .map(|show| {
            let number = here.iter().filter(|(_, sign)| show.has(*sign)).count();
            let to = filter.with(|f| f.show = show);
            (show.label(), Some(number), to, show == filter.show)
        })
        .collect();
    let mut servers = vec![(
        "All servers",
        None,
        filter.with(|f| f.server = None),
        filter.server.is_none(),
    )];
    // More than these are chosen on the page of the server.
    if scene.nodes.len() <= 6 {
        servers.extend(scene.nodes.iter().map(|node| {
            let to = filter.with(|f| f.server = Some(node.name.clone()));
            let chosen = filter.server.as_deref() == Some(node.name.as_str());
            (node.name.as_str(), None, to, chosen)
        }));
    } else if let Some(server) = &filter.server {
        servers.push((server, None, filter.address(), true));
    }
    let mut shown: Vec<_> = here
        .into_iter()
        .filter(|(_, sign)| filter.show.has(*sign))
        .collect();
    sort(&mut shown, filter.sort);
    let none = match filter.show {
        Show::All => ("No apps", "This server reports none."),
        Show::Attention => (
            "No apps need attention",
            "Every app here is running as it should.",
        ),
        Show::Stopped => ("No stopped apps", "Every app here is running."),
    };
    html! {
        (head("Apps", facts, add))
        (coming)
        div class="tools" {
            (choose("Show", &shows))
            @if servers.len() > 2 { (choose("Server", &servers)) }
        }
        @if shown.is_empty() {
            (empty(none.0, html! { p { (none.1) } @if *filter != Filter::default() { (go("Show all apps", None, "/apps", Look::Outlined)) } }))
        } @else {
            (table(scene, &shown, filter))
        }
    }
}

/// The apps of one server, on its page.
pub(crate) fn of_server(scene: &Scene<'_>, list: Vec<Placed<'_>>) -> Html {
    let mut list: Vec<_> = list.into_iter().map(|at| (at, scene.app(at))).collect();
    list.sort_by(|(a, x), (b, y)| {
        (urgency(x.sign), &a.app.name).cmp(&(urgency(y.sign), &b.app.name))
    });
    html! {
        table class="tbl plain" {
            thead { tr { th { "Name" } th { "Status" } th class="c-wide" { "Version" } th class="c-wide" { "Memory" } } }
            tbody { @for (at, is) in &list { tr {
                th scope="row" { a href=(at.address()) { (at.app.name) } }
                td { (is.cell()) }
                td class="c-wide" { code { (at.app.version()) } }
                td class="c-wide" {
                    @if is.sign != Sign::Off && is.sign != Sign::Unknown && at.app.memory_mb() > 0 { (size(at.app.memory_mb())) }
                }
            } } }
        }
    }
}

/// Whether anything could be pressed in this environment at all, for the words on the page of the app.
pub(crate) fn pressable(at: Placed<'_>) -> bool {
    [Action::Start, Action::Stop, Action::Restart]
        .iter()
        .any(|verb| at.app.clicks.contains(verb))
}

#[cfg(test)]
mod tests {
    use super::{Column, Filter, Show};

    #[test]
    fn an_address_holds_only_words_that_are_known() {
        for (query, address) in [
            ("", "/apps"),
            ("show=attention", "/apps?show=attention"),
            (
                "sort=-cpu&server=app-1&show=stopped",
                "/apps?show=stopped&server=app-1&sort=-cpu",
            ),
            ("sort=--cpu&show=x&server=A%22%3E", "/apps"),
            ("sort=nothing&other=1", "/apps"),
            ("not a form", "/apps"),
        ] {
            assert_eq!(Filter::of(query).address(), address, "{query}");
        }
        let filter = Filter {
            show: Show::Attention,
            server: Some("app-1".to_owned()),
            sort: Some((Column::Memory, true)),
        };
        let query = filter.query();
        assert_eq!(Filter::of(query.trim_start_matches('?')), filter);
    }
}
