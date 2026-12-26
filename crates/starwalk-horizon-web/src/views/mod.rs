//! The pages, built from the parts of `sw-ui`. The overview, the apps, the servers and the activity have the new look
//! (docs/ui-plan.md). The others still have the one of docs/mockup, and are replaced one after another.

pub(crate) mod activity;
pub(crate) mod app;
pub(crate) mod apps;
pub(crate) mod audit;
pub(crate) mod errors;
pub(crate) mod events;
pub(crate) mod front;
pub(crate) mod icon;
pub(crate) mod logs;
pub(crate) mod overview;
pub(crate) mod proposals;
pub(crate) mod scene;
pub(crate) mod search;
pub(crate) mod servers;
pub(crate) mod settings;
pub(crate) mod users;

use std::fmt::Write as _;

use sw_docs::config::Mode;
use sw_horizon::registry::Lookup;
use sw_store::{Role, View};
use sw_ui::{AppShell, Html, Icon, NavGroup, NavItem, Status, StatusItem, Tone, Who, banner, html};

use crate::door::Client;
use crate::seen::{self, Report};
use crate::session::Signed;
use crate::state::App;

/// A certificate of a person ends after this long (C7 4).
pub(crate) const CERT_LIFE: u64 = 365 * 86_400;
/// With this many days left or fewer, a new package is offered (C7 9).
pub(crate) const RENEW_AT: u64 = 60;
/// A node whose last report is older than this is silent: a report comes every 30 seconds (C5 8).
const SILENT_AFTER: u64 = 100;
/// The most nodes a page shows.
const MOST_NODES: usize = 200;

/// The whole days left of a certificate made at `issued`.
pub(crate) fn days_left(issued: u64, now: u64) -> u64 {
    issued.saturating_add(CERT_LIFE).saturating_sub(now) / 86_400
}

/// The days left of the certificate that a request came in on.
pub(crate) fn client_days(app: &App, client: &Client) -> u64 {
    let issued = app
        .people()
        .certificate(&client.serial)
        .ok()
        .flatten()
        .map_or(0, |c| c.issued);
    days_left(issued, app.now())
}

pub(crate) const fn role_word(role: Role) -> &'static str {
    match role {
        Role::Admin => "Admin",
        Role::Operator => "Operator",
        Role::Viewer => "Viewer",
        Role::Auditor => "Auditor",
    }
}

/// A node as the pages show it.
#[derive(Debug)]
pub(crate) struct Node {
    pub name: String,
    /// When its last report came in.
    pub last: Option<u64>,
    pub report: Option<Report>,
    /// Cut off: its certificate is cancelled, and the last report it sent is kept.
    pub cut: bool,
}

impl Node {
    pub(crate) fn reporting(&self, now: u64) -> bool {
        self.last
            .is_some_and(|at| now < at.saturating_add(SILENT_AFTER))
    }
}

/// The servers that are enrolled or cut off, with their last report, by name. A problem reading them is logged,
/// and shows as no report.
pub(crate) fn fleet(app: &App) -> Vec<Node> {
    fleet_of(app, view(app).as_ref())
}

/// The same with a view that is open already.
pub(crate) fn fleet_of(app: &App, view: Option<&View>) -> Vec<Node> {
    let names =
        sw_horizon::files::names(&app.layout.registry(), MOST_NODES).unwrap_or_else(|why| {
            (app.log)(&format!("the registry: {why}"));
            Vec::new()
        });
    let mut nodes: Vec<Node> = names
        .into_iter()
        .filter_map(|name| {
            let cut = match sw_horizon::registry::look(&app.layout, &name) {
                Lookup::Active(_) => false,
                Lookup::Revoked(_) => true,
                Lookup::Missing | Lookup::Damaged(_) => return None,
            };
            Some(node(view, name, cut))
        })
        .collect();
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    nodes
}

/// The enrolled servers, with their last report.
pub(crate) fn nodes(app: &App) -> Vec<Node> {
    let mut nodes = fleet(app);
    nodes.retain(|n| !n.cut);
    nodes
}

/// What the web process has of the reports, if there is any yet.
pub(crate) fn view(app: &App) -> Option<View> {
    app.layout
        .view_db()
        .exists()
        .then(|| View::open_read_only(&app.layout.view_db()))
        .and_then(|opened| {
            opened
                .map_err(|why| (app.log)(&format!("the view: {why}")))
                .ok()
        })
}

/// A size in words, from MB.
pub(crate) fn size(mb: u32) -> String {
    // To the nearest tenth, and without it when it is none.
    let tenths = |unit: u64, name: &str| {
        let all = (u64::from(mb) * 10 + unit / 2) / unit;
        match all % 10 {
            0 => format!("{} {name}", all / 10),
            tenth => format!("{}.{tenth} {name}", all / 10),
        }
    };
    match mb {
        0..1024 => format!("{mb} MB"),
        1024..10_240 => tenths(1024, "GB"),
        10_240..1_048_576 => format!("{} GB", (u64::from(mb) + 512) / 1024),
        _ => tenths(1_048_576, "TB"),
    }
}

/// A load in words, from thousandths of one core.
pub(crate) fn load(millis: u32) -> String {
    match millis {
        0 => "0%".to_owned(),
        1..10 => "<1%".to_owned(),
        _ => format!("{}%", millis / 10),
    }
}

/// One server with its last report.
pub(crate) fn node(view: Option<&View>, name: String, cut: bool) -> Node {
    let found = view.and_then(|view| view.report(&name).ok().flatten());
    let last = found.as_ref().map(|(at, _)| *at);
    let report = found.and_then(|(_, document)| seen::report(&document));
    Node {
        name,
        last,
        report,
        cut,
    }
}

fn status(app: &App, client: &Client, days: u64) -> Status {
    let now = app.now();
    let mut items = vec![
        StatusItem {
            dot: if days > RENEW_AT { "ok" } else { "warn" },
            key: "mTLS",
            value: format!("{} · cert {days} d", client.person),
        },
        StatusItem {
            dot: "plain",
            key: "Mode",
            value: match app.config.mode {
                Mode::Single => "single machine".to_owned(),
                Mode::Separate => "own machine".to_owned(),
            },
        },
        StatusItem {
            dot: "dim",
            key: "CA",
            value: "not connected".to_owned(),
        },
    ];
    let nodes = nodes(app);
    let reporting = nodes.iter().filter(|n| n.reporting(now)).count();
    items.push(StatusItem {
        dot: match (reporting, nodes.len()) {
            (_, 0) => "dim",
            (r, n) if r == n => "ok",
            _ => "warn",
        },
        key: "Servers",
        value: if nodes.is_empty() {
            "none yet".to_owned()
        } else {
            format!("{reporting} of {}", nodes.len())
        },
    });
    Status { items }
}

/// A value for an address.
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._".contains(&byte) {
            out.push(char::from(byte));
        } else {
            // Writing into a String cannot fail.
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// An address with these keys and values.
pub(crate) fn address(page: &str, values: &[(&str, String)]) -> String {
    let list: Vec<String> = values
        .iter()
        .map(|(key, value)| format!("{key}={}", encode(value)))
        .collect();
    if list.is_empty() {
        page.to_owned()
    } else {
        format!("{page}?{}", list.join("&"))
    }
}

/// Which link of the menu a page is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Section {
    Proposals,
    Policy,
}

/// The app's frame around a page. Only pages that exist are in the menu.
pub(crate) fn app_page(
    app: &App,
    client: &Client,
    signed: &Signed,
    section: Section,
    title: &str,
    crumbs: &[&str],
    body: Html,
) -> Html {
    let days = client_days(app, client);
    let platform = [
        NavItem {
            key: "home",
            icon: Icon::Home,
            label: "Home",
            href: "/",
        },
        NavItem {
            key: "apps",
            icon: Icon::Play,
            label: "Apps",
            href: "/apps",
        },
        NavItem {
            key: "proposals",
            icon: Icon::Inbox,
            label: "Proposals",
            href: "/proposals",
        },
    ];
    let infrastructure = [NavItem {
        key: "servers",
        icon: Icon::Server,
        label: "Servers",
        href: "/servers",
    }];
    let trust = [
        NavItem {
            key: "activity",
            icon: Icon::Log,
            label: "Activity",
            href: "/activity",
        },
        NavItem {
            key: "policy",
            icon: Icon::Shield,
            label: "Node policy",
            href: "/policy",
        },
        NavItem {
            key: "users",
            icon: Icon::Users,
            label: "Users",
            href: "/users",
        },
    ];
    // Only an Admin sees who has access, so the last entry is for them.
    let trust = if client.role == Role::Admin {
        &trust[..]
    } else {
        trust.split_last().map_or(&trust[..], |(_, others)| others)
    };
    let mut nav = vec![
        NavGroup {
            label: "Platform",
            items: &platform,
        },
        NavGroup {
            label: "Infrastructure",
            items: &infrastructure,
        },
        NavGroup {
            label: "Trust",
            items: trust,
        },
    ];
    // An Auditor does not see apps or servers (C7 8), so the menu does not offer them.
    if client.role == Role::Auditor {
        nav.retain(|group| group.label == "Trust");
    }
    let who = Who {
        name: client.person.clone(),
        detail: format!("{} · cert {days} d", app.config.org),
    };
    let mut all = vec![app.config.org.as_str()];
    all.extend_from_slice(crumbs);
    let csrf = signed.csrf();
    let status = status(app, client, days);
    sw_ui::app(
        &AppShell {
            title,
            active: match section {
                Section::Proposals => "proposals",
                Section::Policy => "policy",
            },
            nav: &nav,
            who: &who,
            crumbs: &all,
            status: &status,
            csrf: &csrf,
        },
        html! {
            // The narrower claim of one machine is said on every page (design 14.5, the setup board).
            @if app.config.mode == Mode::Single {
                (banner(Tone::Info, "Single machine mode", "Horizon and your apps share this server. Fine for trying it out and for small setups. For production, use another server."))
            }
            (body)
        },
    )
}
