//! What every page starts from: the servers with their newest reports, what is being done right now, and
//! what needs somebody. Each state has one word, one shape and one colour here, so that all pages agree
//! (docs/ui-plan.md section 9).

use std::collections::BTreeMap;

use hyper::StatusCode;
use sw_docs::config::Mode;
use sw_docs::v2::Action;
use sw_store::{Role, View};
use sw_ui::library::{self, Library, Picture};
use sw_ui::page::{
    Account, Choice, Entry, Frame, Need, Next, Search, Sign, Switch, Typed, change, face, many,
    picture, state, state_pill, tile,
};
use sw_ui::press::{Act, Ask, Form, Look, asks, go, held, press};
use sw_ui::{Html, Icon, html};

use super::requests::{Request, Standing};
use super::{Node, client_days, role_word};
use crate::history::{self, Range};
use crate::http::{CUT, Reply, page};
use crate::members::Ctx;
use crate::pressed::{self, Waiting};
use crate::seen::{App, Report};
use crate::state::lock;
use crate::time::{ago, day, span};

/// The most apps or servers that the switcher lists.
const MOST_SWITCH: usize = 60;
/// From this share of its disk on, a server needs somebody.
const DISK_WARN: u32 = 85;
/// A server's certificate lasts 90 days and is renewed at half of that (C5 13), so one that ends this soon is not being
/// renewed.
const CERT_WARN: u64 = 14 * 86_400;
/// The days before the end of one's own access at which it is said.
const ACCESS_WARN: u64 = super::users::SOON;

/// How something is, in one word, and since when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Is {
    pub sign: Sign,
    pub word: &'static str,
    /// `for 3 h`, `2 min ago`, or why nobody knows.
    pub since: String,
}

impl Is {
    fn new(sign: Sign, word: &'static str, since: String) -> Is {
        Is { sign, word, since }
    }

    pub(crate) fn cell(&self) -> Html {
        html! { (state(self.sign, self.word)) @if !self.since.is_empty() { small { (self.since) } } }
    }

    pub(crate) fn pill(&self) -> Html {
        let words = if self.since.is_empty() || self.sign == Sign::Unknown {
            self.word.to_owned()
        } else {
            format!("{} {}", self.word, self.since)
        };
        state_pill(self.sign, &words)
    }
}

/// The word for what is being done.
const fn doing(action: Action) -> &'static str {
    match action {
        Action::Backup => "Backing up",
        Action::Deploy => "Applying changes",
        Action::Lock => "Locking",
        Action::MoveBack => "Moving back",
        Action::Remove => "Removing",
        Action::Restart => "Restarting",
        Action::Restore => "Restoring",
        Action::Start => "Starting",
        Action::Stop => "Stopping",
        Action::Undo => "Rolling back",
        Action::Unlock => "Unlocking",
        Action::SelfOff | Action::Update => "Updating",
    }
}

/// How a container is, or an app, by the word of the report.
pub(crate) fn word_of(state: &str) -> (Sign, &'static str) {
    match state {
        "running" => (Sign::Good, "Running"),
        "starting" => (Sign::Busy, "Starting"),
        "stopped" => (Sign::Off, "Stopped"),
        "done" => (Sign::Off, "Completed"),
        "unhealthy" => (Sign::Ill, "Unhealthy"),
        "failed" => (Sign::Bad, "Error"),
        _ => (Sign::Unknown, "Unknown"),
    }
}

/// An app on its server.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Placed<'a> {
    pub node: &'a Node,
    pub app: &'a App,
}

impl Placed<'_> {
    pub(crate) fn address(&self) -> String {
        format!("/apps/{}/{}", self.node.name, self.app.name)
    }
}

/// Whether something can be done from here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum May {
    /// The role, the agent or the rules of the server do not allow it.
    Never,
    NotNow(String),
    Yes,
}

/// What will be missing.
pub(crate) const STOPS: &str = "It goes offline until somebody starts it again. Its data is kept.";

/// Everything that a page is made from.
pub(crate) struct Scene<'a> {
    pub ctx: &'a Ctx<'a>,
    pub now: u64,
    /// The servers that are enrolled, by name.
    pub nodes: Vec<Node>,
    pub view: Option<View>,
    /// What was pressed and has not ended.
    waiting: Vec<Waiting>,
    /// How many proposals wait for signatures.
    requests: Vec<Request>,
    /// The servers that were disconnected.
    pub gone: Vec<String>,
    pub writer: bool,
    /// Whether this person sees apps and servers. An Auditor does not (C7 8), and has none of them here.
    pub sees: bool,
    pub admin: bool,
    /// The others whose access ends soon, and the days that are left, for an Admin.
    ending: Vec<(String, u64)>,
    /// The icons that people chose, by server and app. The app is empty for the server itself.
    icons: BTreeMap<(String, String), Picture>,
    csrf: String,
}

impl<'a> Scene<'a> {
    /// What the reader of a page may open from a sentence of the activity.
    pub(crate) const fn opens(&self) -> super::activity::Sees {
        super::activity::Sees {
            apps: self.sees,
            users: self.admin,
        }
    }

    pub(crate) fn of(ctx: &'a Ctx<'a>) -> Result<Scene<'a>, Reply> {
        let view = super::view(ctx.app);
        let sees = ctx.client.role != Role::Auditor;
        let mut nodes = if sees {
            super::fleet_of(ctx.app, view.as_ref())
        } else {
            Vec::new()
        };
        let gone = nodes
            .iter()
            .filter(|node| node.cut)
            .map(|node| node.name.clone())
            .collect();
        nodes.retain(|node| !node.cut);
        let mut requests = if sees {
            crate::requests::waiting(ctx)?
        } else {
            Vec::new()
        };
        // Nothing reaches a server that was disconnected.
        requests.retain(|one: &Request| nodes.iter().any(|node| node.name == one.node));
        let waiting = pressed::waiting(ctx.app, view.as_ref(), &nodes)
            .map_err(|why| ctx.failed(&format!("the view: {why}")))?;
        let admin = ctx.client.role == Role::Admin;
        let ending = if admin {
            crate::members::ending(ctx, ACCESS_WARN)?
        } else {
            Vec::new()
        };
        let icons = ctx.app.people().icons();
        let icons = icons
            .map_err(|why| ctx.failed(&format!("the people: {why}")))?
            .into_iter()
            // One that is not in this version is as if nobody had chosen.
            .filter_map(|held| {
                let which = library::chosen(Library::of(&held.library)?, &held.name)?;
                Some(((held.node, held.app), which))
            })
            .collect();
        Ok(Scene {
            now: ctx.app.now(),
            nodes,
            view,
            waiting,
            requests,
            gone,
            writer: ctx.writer().is_ok(),
            sees,
            admin,
            ending,
            icons,
            csrf: ctx.signed.csrf(),
            ctx,
        })
    }

    pub(crate) fn apps(&self) -> Vec<Placed<'_>> {
        self.nodes.iter().flat_map(on_server).collect()
    }

    fn pressed(&self, node: &str, app: Option<&str>) -> Option<Action> {
        self.waiting
            .iter()
            .rev()
            .find(|w| w.node == node && w.app.as_deref() == app)
            .map(|w| w.verb)
    }

    /// The line of the log of an app that fails, for those who may read logs (C7 8).
    pub(crate) fn said(&self, at: Placed<'_>) -> Html {
        let said = self
            .writer
            .then(|| lock(&self.ctx.app.trouble).said(&at.node.name, &at.app.name))
            .flatten();
        html! {
            @if let Some(said) = said {
                p class="said" {
                    span { "From the log" @if let Some(moment) = said.at { ", " (ago(moment, self.now)) } ":" }
                    " " code { (said.text) }
                }
            }
        }
    }

    pub(crate) fn log(&self, line: &str) {
        (self.ctx.app.log)(line);
    }

    /// The values of a server or of an app over a range. A problem is logged, and shows as no data.
    pub(crate) fn series(&self, node: &str, app: Option<&str>, range: Range) -> history::Series {
        self.view
            .as_ref()
            .and_then(|view| {
                history::series(view, node, app, range, self.now)
                    .map_err(|why| self.log(&format!("the view: {why}")))
                    .ok()
            })
            .unwrap_or_else(|| history::blank(range, self.now))
    }

    /// The load of the last hour, in 20 ticks.
    pub(crate) fn recent(&self, node: &str, app: Option<&str>) -> Vec<Option<u32>> {
        self.series(node, app, Range::Hour)
            .chunks(3)
            .map(|three| {
                three
                    .iter()
                    .filter_map(|(_, usage)| usage.map(|u| u.cpu))
                    .max()
            })
            .collect()
    }

    pub(crate) fn csrf(&self) -> &str {
        &self.csrf
    }

    /// The icon that somebody chose.
    pub(crate) fn chosen(&self, node: &str, app: &str) -> Option<Picture> {
        self.icons.get(&(node.to_owned(), app.to_owned())).cloned()
    }

    /// The icon of an app, and whether somebody chose it.
    pub(crate) fn app_picture(&self, at: Placed<'_>) -> (Picture, bool) {
        if let Some(which) = self.chosen(&at.node.name, &at.app.name) {
            return (which, true);
        }
        let image = at.app.image.as_ref();
        let which = library::of_app(
            &at.app.name,
            image.map(|image| (image.registry.as_str(), image.path.as_str())),
        );
        (which, false)
    }

    /// The icon of a server, and whether somebody chose it. Without a choice it is the logo of its system, once it has
    /// reported.
    pub(crate) fn server_picture(&self, node: &Node) -> (Option<Picture>, bool) {
        if let Some(which) = self.chosen(&node.name, "") {
            return (Some(which), true);
        }
        let system = node.report.as_ref().map_or("", |report| &report.os);
        (library::of_system(system), false)
    }

    /// A big tile as the way to another icon, for those who may choose one.
    pub(crate) fn changeable(&self, mark: Html, node: &Node, page: &str) -> Html {
        if self.writer && !node.cut {
            change(mark, &format!("{page}/icon"))
        } else {
            mark
        }
    }

    /// The icon of an app. It has its colour while the app runs, or should.
    pub(crate) fn app_tile(&self, at: Placed<'_>, big: bool) -> Html {
        let (which, _) = self.app_picture(at);
        let pale = matches!(self.app(at).sign, Sign::Off | Sign::Unknown);
        picture(&which, big, pale)
    }

    /// The icon of a server. It has its colour while the server reports.
    pub(crate) fn server_tile(&self, node: &Node, big: bool) -> Html {
        match self.server_picture(node).0 {
            Some(which) => picture(&which, big, !node.reporting(self.now)),
            None => tile(Icon::Server, big),
        }
    }

    /// How a server is.
    pub(crate) fn server(&self, node: &Node) -> Is {
        let locked = node.report.as_ref().and_then(|r| r.more.locked);
        match node.last {
            _ if node.cut => Is::new(Sign::Off, "Disconnected", String::new()),
            None => Is::new(Sign::Unknown, "No report yet", String::new()),
            Some(at) if !node.reporting(self.now) => Is::new(
                Sign::Bad,
                "Offline",
                format!("for {}", span(self.now.saturating_sub(at))),
            ),
            // What the server reports counts more than what was pressed.
            Some(_) if locked.is_none() && self.pressed(&node.name, None).is_some() => {
                Is::new(Sign::Busy, "Locking", String::new())
            }
            Some(at) => match locked {
                Some(since) => Is::new(Sign::Warn, "Locked", ago(since, self.now)),
                None => Is::new(Sign::Good, "Online", ago(at, self.now)),
            },
        }
    }

    /// How an app is.
    pub(crate) fn app(&self, at: Placed<'_>) -> Is {
        let (node, app) = (at.node, at.app);
        if !node.reporting(self.now) {
            let why = if node.cut { "disconnected" } else { "offline" };
            return Is::new(Sign::Unknown, "Unknown", format!("{} is {why}", node.name));
        }
        if let Some(action) = app
            .doing
            .or_else(|| self.pressed(&node.name, Some(&app.name)))
        {
            return Is::new(Sign::Busy, doing(action), String::new());
        }
        let (sign, word) = word_of(&app.state);
        let since = match sign {
            Sign::Off => ago(app.since, self.now),
            _ => format!("for {}", span(self.now.saturating_sub(app.since))),
        };
        Is::new(sign, word, since)
    }

    /// Why nothing can be done with a server's apps now.
    fn closed(&self, node: &Node) -> Option<String> {
        if !node.reporting(self.now) {
            Some(format!("{} is offline", node.name))
        } else if node
            .report
            .as_ref()
            .is_some_and(|r| r.more.locked.is_some())
        {
            Some(format!("{} is locked", node.name))
        } else {
            None
        }
    }

    /// Whether an action on an app can be sent now.
    pub(crate) fn may(&self, at: Placed<'_>, act: Act) -> May {
        let app = at.app;
        let verb = match act {
            Act::Start => Action::Start,
            Act::Stop => Action::Stop,
            Act::Restart => Action::Restart,
            _ => return May::Never,
        };
        if !self.writer || !app.clicks.contains(&verb) {
            return May::Never;
        }
        if let Some(why) = self.closed(at.node) {
            May::NotNow(why)
        } else if self.app(at).sign == Sign::Busy && app.state != "starting" {
            May::NotNow("An action is in progress".to_owned())
        } else if !app.fits && act != Act::Stop {
            May::NotNow(format!(
                "{} no longer fits the policy of {}",
                app.name, at.node.name
            ))
        } else {
            May::Yes
        }
    }

    /// Whether a server can be locked now.
    pub(crate) fn may_lock(&self, node: &Node) -> May {
        // Every server of version 2 takes a lock, whatever its policy says (C2 9.2). `lock` in `can` of a report is
        // something else: the lock around apps (C6).
        let open = |report: &Report| !report.outdated && report.more.locked.is_none();
        if !self.writer || !node.report.as_ref().is_some_and(open) {
            return May::Never;
        }
        match self.closed(node) {
            Some(why) => May::NotNow(why),
            None if self.pressed(&node.name, None).is_some() => {
                May::NotNow("It is being locked".to_owned())
            }
            None => May::Yes,
        }
    }

    /// What a lock means for a server.
    pub(crate) fn locks(node: &Node) -> String {
        format!(
            "Nobody can start, stop or restart {} from Horizon until root unlocks it on the server. What runs keeps running.",
            match node.report.as_ref().map_or(0, |r| r.apps.len()) {
                0 => "an app on it".to_owned(),
                1 => "its app".to_owned(),
                n => format!("its {n} apps"),
            }
        )
    }

    /// The form of an action on what has this address.
    pub(crate) fn form<'b>(&'b self, to: &'b str, back: &'b str) -> Form<'b> {
        Form {
            to,
            csrf: &self.csrf,
            back,
        }
    }

    /// A button for an app, or nothing when the role, the agent or the rules of the server never allow it.
    pub(crate) fn button(&self, at: Placed<'_>, act: Act, look: Look, back: &str) -> Option<Html> {
        let (node, app) = (&at.node.name, at.app);
        match self.may(at, act) {
            May::Never => return None,
            May::NotNow(why) => return Some(held(act, look, &app.name, &why)),
            May::Yes => {}
        }
        let to = at.address();
        let form = self.form(&to, back);
        Some(if act == Act::Stop {
            asks(
                &Ask {
                    id: &format!("stop_{node}_{}", app.name),
                    act,
                    of: &app.name,
                    what: STOPS,
                    form,
                },
                look,
            )
        } else {
            press(act, look, &form, &app.name)
        })
    }

    /// The button that locks a server, or nothing when it cannot be locked from here.
    pub(crate) fn lock(&self, node: &Node, look: Look, back: &str) -> Option<Html> {
        match self.may_lock(node) {
            May::Never => return None,
            May::NotNow(why) => return Some(held(Act::Lock, look, &node.name, &why)),
            May::Yes => {}
        }
        let to = format!("/servers/{}", node.name);
        Some(asks(
            &Ask {
                id: &format!("lock_{}", node.name),
                act: Act::Lock,
                of: &node.name,
                what: &Self::locks(node),
                form: self.form(&to, back),
            },
            look,
        ))
    }

    /// What asks for an app that its server does not report yet.
    pub(crate) fn coming(&self) -> impl Iterator<Item = (&str, &Request)> {
        self.requests.iter().filter_map(|request| {
            let app = request.app.as_deref().filter(|_| request.deploys)?;
            (!self.reports(&request.node, app)).then_some((app, request))
        })
    }

    /// The page of an app, or of its server while there is no such app and nobody asked for one.
    pub(crate) fn place(&self, node: &str, app: Option<&str>) -> String {
        let is = |app: &&str| {
            let mut coming = self.coming();
            self.reports(node, app) || coming.any(|(name, one)| name == *app && one.node == node)
        };
        match app.filter(is) {
            Some(app) => format!("/apps/{node}/{app}"),
            None => format!("/servers/{node}"),
        }
    }

    fn reports(&self, node: &str, app: &str) -> bool {
        self.nodes
            .iter()
            .filter(|one| one.name == node)
            .flat_map(on_server)
            .any(|at| at.app.name == app)
    }

    /// What waits for an approval of this app, or on this server for an app that it does not report.
    pub(crate) fn requested(&self, node: &str, app: Option<&str>) -> Html {
        let of = self.requests.iter().filter(|request| {
            request.node == node
                && match app {
                    Some(app) => request.app.as_deref() == Some(app),
                    None => !request
                        .app
                        .as_deref()
                        .is_some_and(|app| self.reports(node, app)),
                }
        });
        html! { @for request in of { (request.note(self)) } }
    }

    /// The link to the log of an app, for who may read it.
    pub(crate) fn logs(&self, at: Placed<'_>, look: Look) -> Option<Html> {
        let word = if look == Look::Row {
            format!("Logs of {}", at.app.name)
        } else {
            "Logs".to_owned()
        };
        self.writer.then(|| {
            go(
                &word,
                Some(Icon::Logs),
                &format!("{}/logs", at.address()),
                look,
            )
        })
    }

    fn server_needs(&self, node: &Node, list: &mut Vec<Need>) {
        let name = &node.name;
        let to = format!("/servers/{name}");
        let details = || go("Details", None, &to, Look::Outlined);
        let mut add = |bad, tag, icon, title: String, what: String, since: String| {
            list.push(Need {
                bad,
                tag,
                mark: tile(icon, false),
                title,
                what,
                more: html! {},
                since,
                to: to.clone(),
                acts: details(),
            });
        };
        let Some(report) = &node.report else {
            return;
        };
        if report.disk_percent >= DISK_WARN {
            let days = self.view.as_ref().and_then(|view| {
                history::full_in(view, name, self.now)
                    .map_err(|why| self.log(&format!("the view: {why}")))
                    .ok()
                    .flatten()
            });
            let free = match report.more.disk_free_mb {
                0 => String::new(),
                free => format!("{} free. ", super::size(free)),
            };
            let when = match days {
                Some(0) => "At the rate of the last week it is full today.".to_owned(),
                Some(days) => format!(
                    "At the rate of the last week it is full in about {}.",
                    many(usize::try_from(days).unwrap_or(usize::MAX), "day")
                ),
                None => "Free some space, or apps on it may stop working.".to_owned(),
            };
            add(
                report.disk_percent >= 95,
                if report.disk_percent >= 95 {
                    "Critical"
                } else {
                    "Warning"
                },
                Icon::Disk,
                format!("{name}: disk {}% full", report.disk_percent),
                format!("{free}{when}"),
                String::new(),
            );
        }
        if let Some(since) = report.more.locked {
            add(
                false,
                "Locked",
                Icon::Lock,
                format!("{name} is locked"),
                "Actions from Horizon are blocked. Its apps keep running.".to_owned(),
                ago(since, self.now),
            );
        }
        if let Some((title, what)) = trouble(&report.state) {
            add(
                false,
                "Warning",
                Icon::Shield,
                format!("{name} {title}"),
                what.to_owned(),
                String::new(),
            );
        }
        if !report.clock_synced {
            add(
                false,
                "Warning",
                Icon::Clock,
                format!("{name}: clock is not synchronised"),
                "It refuses actions when its clock is more than a minute off. Turn on time synchronisation on it."
                    .to_owned(),
                String::new(),
            );
        }
        if report.cert_expires < self.now.saturating_add(CERT_WARN) {
            add(
                false,
                "Warning",
                Icon::Key,
                format!("{name}: certificate is not being renewed"),
                format!(
                    "It expires on {}, and then the server can no longer connect.",
                    day(report.cert_expires, self.now)
                ),
                String::new(),
            );
        }
        if report.outdated {
            add(
                false,
                "Outdated",
                Icon::Refresh,
                format!("{name} has an outdated agent"),
                "Its apps keep running, but Horizon cannot start or stop them until it is updated."
                    .to_owned(),
                String::new(),
            );
        }
    }

    /// What needs somebody, the most severe first.
    pub(crate) fn needs(&self) -> Vec<Need> {
        let mut list = Vec::new();
        for node in &self.nodes {
            let Some(at) = node.last.filter(|_| !node.reporting(self.now)) else {
                continue;
            };
            let to = format!("/servers/{}", node.name);
            let apps = node.report.as_ref().map_or(0, |r| r.apps.len());
            let what = match apps {
                0 => "No app is on it.".to_owned(),
                n => format!(
                    "Its {} may still be running.",
                    if n == 1 {
                        "app".to_owned()
                    } else {
                        format!("{n} apps")
                    }
                ),
            };
            list.push(Need {
                bad: true,
                tag: "Critical",
                mark: self.server_tile(node, false),
                title: format!("{} is offline", node.name),
                what: format!(
                    "No report since {}. {what}",
                    crate::time::since(at, self.now)
                ),
                more: html! {},
                since: ago(at, self.now),
                acts: go("Troubleshoot", None, &to, Look::Outlined),
                to,
            });
        }
        let apps = self.apps();
        // One filled button at most, and only while an app is down (docs/ui-plan.md section 5).
        let mut first = true;
        for sign in [Sign::Bad, Sign::Ill] {
            for at in apps.iter().filter(|at| self.app(**at).sign == sign) {
                let (name, bad) = (&at.app.name, sign == Sign::Bad);
                let look = if bad && first {
                    Look::Main
                } else {
                    Look::Outlined
                };
                let button = self.button(*at, Act::Restart, look, "overview");
                first &= !(bad && button.is_some());
                let restarts = match at.app.restarts {
                    0 => String::new(),
                    n => format!(
                        " It was restarted {}.",
                        many(usize::try_from(n).unwrap_or(0), "time")
                    ),
                };
                list.push(Need {
                    bad,
                    tag: if bad { "Critical" } else { "Warning" },
                    mark: self.app_tile(*at, false),
                    title: if bad { format!("{name} is down") } else { format!("{name} is unhealthy") },
                    what: if bad {
                        format!("It ended or does not start on {}.{restarts}", at.node.name)
                    } else {
                        format!("It runs on {}, but its health check fails.{restarts}", at.node.name)
                    },
                    more: self.said(*at),
                    since: ago(at.app.since, self.now),
                    to: at.address(),
                    acts: html! { @if let Some(logs) = self.logs(*at, Look::Plain) { (logs) } @if let Some(button) = button { (button) } },
                });
            }
        }
        for node in self.nodes.iter().filter(|n| n.reporting(self.now)) {
            self.server_needs(node, &mut list);
        }
        if self.writer {
            for request in &self.requests {
                if request.asks(&self.ctx.client.person) {
                    list.push(
                        request.need(self.place(&request.node, request.app.as_deref()), self.now),
                    );
                }
            }
        }
        let days = client_days(self.ctx.app, self.ctx.client);
        if days <= ACCESS_WARN {
            list.push(Need {
                bad: false,
                tag: "Access",
                mark: tile(Icon::Key, false),
                title: match days {
                    0 => "Your access expires today".to_owned(),
                    _ => format!(
                        "Your access expires in {}",
                        many(usize::try_from(days).unwrap_or(0), "day")
                    ),
                },
                what: "Without a new certificate you can no longer sign in.".to_owned(),
                more: html! {},
                since: String::new(),
                to: "/renew".to_owned(),
                acts: go("Renew access", None, "/renew", Look::Outlined),
            });
        }
        for (name, days) in &self.ending {
            let to = format!("/users/{name}");
            list.push(Need {
                bad: false,
                tag: "Access",
                mark: face(name),
                title: match days {
                    0 => format!("Access of {name} expires today"),
                    _ => format!(
                        "Access of {name} expires in {}",
                        many(usize::try_from(*days).unwrap_or(0), "day")
                    ),
                },
                what: "After that they can no longer sign in.".to_owned(),
                more: html! {},
                since: String::new(),
                acts: go("Renew access", None, &format!("{to}/renew"), Look::Outlined),
                to,
            });
        }
        // Stable, so what is alike keeps its order.
        list.sort_by_key(|need| !need.bad);
        list
    }

    /// Whether the server is one that reports now.
    pub(crate) fn answers(&self, node: &str) -> bool {
        let mut nodes = self.nodes.iter();
        nodes.any(|one| one.name == node && one.reporting(self.now))
    }

    /// Whether something is being done now.
    fn busy(&self) -> bool {
        let sent = |one: &Request| one.standing == Standing::Sent && self.answers(&one.node);
        !self.waiting.is_empty()
            || self.coming().any(|(_, one)| sent(one))
            || self
                .apps()
                .iter()
                .any(|at| at.node.reporting(self.now) && at.app.doing.is_some())
    }

    /// The other apps or servers, by name. With very many apps, those of the same server.
    fn switch(&self, of: Switching<'_>) -> Switch {
        match of {
            Switching::App(node, name, tab) => {
                let mut apps = self.apps();
                let all = apps.len() > MOST_SWITCH;
                if all {
                    apps.retain(|at| at.node.name == node);
                    apps.truncate(MOST_SWITCH);
                }
                apps.sort_by(|a, b| (&a.app.name, &a.node.name).cmp(&(&b.app.name, &b.node.name)));
                let list = apps.into_iter().map(|at| {
                    let is = self.app(at);
                    Choice {
                        mark: self.app_tile(at, false),
                        name: at.app.name.clone(),
                        under: at.node.name.clone(),
                        state: state(is.sign, is.word),
                        to: format!("{}{tab}", at.address()),
                        here: at.node.name == node && at.app.name == name,
                    }
                });
                Switch {
                    say: "switch app",
                    list: list.collect(),
                    all: all.then_some(("All apps", "/apps")),
                }
            }
            Switching::Server(name, tab) => {
                let list = self.nodes.iter().take(MOST_SWITCH).map(|node| {
                    let is = self.server(node);
                    Choice {
                        mark: self.server_tile(node, false),
                        name: node.name.clone(),
                        under: String::new(),
                        state: state(is.sign, is.word),
                        to: format!("/servers/{}{tab}", node.name),
                        here: node.name == name,
                    }
                });
                Switch {
                    say: "switch server",
                    list: list.collect(),
                    all: (self.nodes.len() > MOST_SWITCH).then_some(("All servers", "/servers")),
                }
            }
        }
    }

    /// A whole page. `live` is false for one where something is typed.
    pub(crate) fn page(&self, sheet: &Sheet<'_>, needs: &[Need], body: Html) -> Reply {
        self.whole(sheet, needs, body, None)
    }

    /// The same, for a page that goes on to an address by itself.
    pub(crate) fn page_to(&self, sheet: &Sheet<'_>, body: Html, to: &str) -> Reply {
        self.whole(sheet, &self.needs(), body, Some(to))
    }

    fn whole(&self, sheet: &Sheet<'_>, needs: &[Need], body: Html, to: Option<&str>) -> Reply {
        let body = body.into_string();
        let open = body.contains(CUT);
        // A page is loaded again after 30 seconds, and after 3 while something is being done. One with lines that open
        // to be read would close them, so it is loaded again only for what is being done.
        let reads = body.contains("<details");
        // An app that is not reported yet has a state only on its own page.
        let begins = body.contains("class=\"st pill busy\"");
        let again = if self.busy() || begins {
            Some(3)
        } else {
            (!reads).then_some(30)
        }
        .filter(|_| sheet.live && !open);
        let app = self.ctx.app;
        let client = self.ctx.client;
        let apps = self
            .nodes
            .iter()
            .filter_map(|n| n.report.as_ref())
            .map(|r| r.apps.len())
            .sum();
        let entry = |key, icon, label, href, number, manage| Entry {
            key,
            icon,
            label,
            href,
            number,
            manage,
        };
        let menu = [
            entry("overview", Icon::Overview, "Overview", "/", None, false),
            entry("apps", Icon::Apps, "Apps", "/apps", Some(apps), false),
            entry(
                "servers",
                Icon::Server,
                "Servers",
                "/servers",
                Some(self.nodes.len()),
                false,
            ),
            entry(
                "activity",
                Icon::Activity,
                "Activity",
                "/activity",
                None,
                false,
            ),
        ];
        let mut menu = menu.to_vec();
        // Only an Admin sees who has access, and the settings. Everybody opens their own page from the foot of the menu.
        if self.admin {
            menu.push(entry("users", Icon::Users, "Users", "/users", None, true));
            menu.push(entry(
                "settings",
                Icon::Sliders,
                "Settings",
                "/settings",
                None,
                true,
            ));
        }
        let audits = [
            entry(
                "activity",
                Icon::Activity,
                "Activity",
                "/activity",
                None,
                false,
            ),
            entry("policy", Icon::Shield, "Policy", "/policy", None, true),
        ];
        let days = client_days(app, client);
        let access = format!(
            "access expires in {}",
            many(usize::try_from(days).unwrap_or(0), "day")
        );
        let online: Vec<bool> = self.nodes.iter().map(|n| n.reporting(self.now)).collect();
        let told = lock(&app.pressed).show(&self.ctx.signed.token, self.now);
        let switch = sheet.switch.map(|of| self.switch(of));
        let frame = Frame {
            title: sheet.title,
            org: &app.config.org,
            active: sheet.active,
            menu: if self.sees { &menu } else { &audits },
            crumbs: sheet.crumbs,
            switch: switch.as_ref(),
            search: Search {
                say: match client.role {
                    Role::Admin => "Search apps, servers, users",
                    Role::Auditor => "Search pages",
                    Role::Operator | Role::Viewer => "Search apps and servers",
                },
                typed: sheet.typed,
            },
            account: &Account {
                name: &client.person,
                role: role_word(client.role),
                access: &access,
            },
            servers: &online,
            needs,
            csrf: &self.csrf,
            told: told.as_ref(),
            next: to.map(Next::To).or(again.map(Next::Again)),
            open,
            single: app.config.mode == Mode::Single,
        };
        page(sheet.status, frame.draw(Html::from_already_escaped(body)))
    }
}

/// What a page is.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sheet<'a> {
    pub status: StatusCode,
    pub title: &'a str,
    /// The key of the entry of the menu.
    pub active: &'a str,
    pub crumbs: &'a [(&'a str, &'a str)],
    /// It is loaded again by itself.
    pub live: bool,
    pub switch: Option<Switching<'a>>,
    /// Only the page of the search has it.
    pub typed: Option<Typed<'a>>,
}

/// The app or the server of a page and the tab that is open, which stays open on the page of another one.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Switching<'a> {
    App(&'a str, &'a str, &'static str),
    Server(&'a str, &'static str),
}

impl<'a> Sheet<'a> {
    pub(crate) fn live(title: &'a str, active: &'a str, crumbs: &'a [(&'a str, &'a str)]) -> Self {
        Sheet {
            status: StatusCode::OK,
            title,
            active,
            crumbs,
            live: true,
            switch: None,
            typed: None,
        }
    }
}

/// The apps that a server reports.
pub(crate) fn on_server(node: &Node) -> impl Iterator<Item = Placed<'_>> {
    node.report
        .iter()
        .flat_map(|report| &report.apps)
        .map(move |app| Placed { node, app })
}

/// What is wrong, when a server says something is: what it is, after its name, and what follows.
pub(crate) fn trouble(state: &str) -> Option<(&'static str, &'static str)> {
    match state {
        "ok" => None,
        "quarantine" => Some((
            "lost its records",
            "It refuses every change for a while, so that an old approval cannot be used again. Its apps keep running.",
        )),
        "policy_invalid" => Some((
            "has a policy file that is not valid",
            "It works with the last good policy. Root on that server has to fix the file.",
        )),
        "no_policy" => Some((
            "has no policy",
            "It refuses every change until root on that server gives it one.",
        )),
        _ => Some((
            "reports a problem",
            "This Horizon does not know it. Update Horizon.",
        )),
    }
}
