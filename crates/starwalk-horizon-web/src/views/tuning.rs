//! The tab with the settings of an app (docs/ui-plan.md section 8.3).

use sw_docs::v2::approval::{Deploy, Health};
use sw_docs::v2::changes::Asked;
use sw_docs::v2::policy::{Click, Environment};
use sw_docs::v2::report::Updates;
use sw_ui::page::{Weight, choose_one, field, note};
use sw_ui::press::{Act, Look, go, held, press, submits};
use sw_ui::{Html, Icon, html, icon};

use super::app::top;
use super::scene::{Placed, Scene};
use super::settings::part;
use super::size;
use crate::session::hex;
use crate::tuning::{Base, Closed, Typed, Variable};

/// The limits that can be chosen, in megabytes.
const SIZES: [u32; 12] = [
    64, 128, 256, 512, 1024, 1536, 2048, 3072, 4096, 8192, 16_384, 32_768,
];

/// What the page shows.
pub(crate) enum Page<'a> {
    Closed(Closed),
    Open {
        base: &'a Base,
        typed: &'a Typed,
        /// There is a draft.
        kept: bool,
        /// Another approval is in force than the one that the draft began from.
        moved: bool,
        /// A field does not fit, so nothing was kept.
        wrong: bool,
    },
}

/// Whether `sw` of today can write such an app.
pub(crate) fn can(deploy: &Deploy) -> bool {
    deploy.data.is_empty() && deploy.files.is_empty() && deploy.lent.is_empty()
}

impl Placed<'_> {
    /// The rules of its environment.
    pub(crate) fn rule(&self) -> Option<&Environment> {
        let rules = self.node.report.as_ref()?.more.rules.as_ref()?;
        rules
            .environments
            .iter()
            .find(|one| one.name == self.app.environment)
    }
}

fn remove(name: &str, of: &str, gone: bool) -> Html {
    html! {
        label class="ib" data-tip="Remove" {
            input type="checkbox" name=(name) value="yes" checked[gone] aria-label=(format!("Remove {of}"));
            (icon(Icon::Trash))
        }
    }
}

fn variable(one: &Variable) -> Html {
    let (of, name) = (&one.container, &one.name);
    let id = format!("v-{of}-{name}");
    let new = one.now.as_ref() != Some(&one.value);
    html! {
        div class=(if new { "var new" } else { "var" }) {
            label for=(id) { code { (name) } }
            @if one.fixed() {
                input id=(id) value="Several lines" disabled;
            } @else {
                input id=(id) name=(format!("v {of} {name}")) value=(one.value) maxlength="4096" autocomplete="off" autocapitalize="none" spellcheck="false"
                    aria-invalid=[(!one.wrong.is_empty()).then_some("true")];
            }
            (remove(&format!("d {of} {name}"), name, one.gone))
            @if !one.wrong.is_empty() { p class="err" role="alert" { (one.wrong) } }
        }
    }
}

fn variables(typed: &Typed) -> Html {
    let many = typed.fresh.len() > 1;
    html! {
        @for fresh in &typed.fresh {
            @let of = &fresh.container;
            @if many { h3 { (of) } }
            div class="env" {
                @for one in typed.variables.iter().filter(|one| one.container == *of) { (variable(one)) }
                div class="var add" {
                    input name=(format!("k {of}")) value=(fresh.name) placeholder="NAME" aria-label=(format!("Name of a new variable of {of}")) autocomplete="off" autocapitalize="none" spellcheck="false";
                    input name=(format!("n {of}")) value=(fresh.value) placeholder="value" aria-label=(format!("Value of a new variable of {of}")) maxlength="4096" autocomplete="off" autocapitalize="none" spellcheck="false";
                    (submits(Act::AddVariable, Look::Row))
                    @if !fresh.wrong.is_empty() { p class="err" role="alert" { (fresh.wrong) } }
                }
            }
        }
    }
}

fn memory(typed: &Typed, used: Option<u32>, needed: bool) -> Html {
    let mut list = SIZES.to_vec();
    if let Some(own) = typed.memory.filter(|own| !SIZES.contains(own)) {
        list.push(own);
        list.sort_unstable();
    }
    html! {
        div class="limit" {
            label class="sel" {
                span class="hid" { "Memory limit" }
                select name="memory" {
                    @if !needed || typed.memory.is_none() { option value="" selected[typed.memory.is_none()] { "No limit" } }
                    @for one in list { option value=(one) selected[typed.memory == Some(one)] { (size(one)) } }
                }
                (icon(Icon::Down))
            }
            @if let Some(used) = used { small { (size(used)) " used now" } }
        }
    }
}

fn updates(typed: &Typed, rule: Option<&Environment>) -> Html {
    let click = rule.is_none_or(|rule| rule.clicks.contains(&Click::Update));
    let is = |one| typed.updates == one;
    let mut list = vec![(
        Updates::Show.as_str(),
        "With a click",
        "Horizon shows a new version. You press Update.",
        is(Updates::Show),
    )];
    if click || is(Updates::SelfDone) {
        list.push((
            Updates::SelfDone.as_str(),
            "By itself, at night",
            "The server updates the app and goes back if the new version does not start.",
            is(Updates::SelfDone),
        ));
    }
    list.push((
        Updates::Touch.as_str(),
        "With your security key",
        "You approve every new version.",
        is(Updates::Touch),
    ));
    let least = rule.map_or(0, |rule| rule.wait_days_min);
    let hint = if least > 0 {
        format!(
            "From {least} to 30. A new version waits this long, so that others find its faults."
        )
    } else {
        "From 0 to 30. A new version waits this long, so that others find its faults.".to_owned()
    };
    html! {
        (choose_one("New versions are installed", "updates", &list))
        (field(html! { "Days to wait" }, "wait", &typed.wait, &hint, true, &typed.wrong_wait))
    }
}

const fn access(of: Asked) -> (&'static str, &'static str) {
    match of {
        Asked::AllRights => (
            "All rights",
            "Every right of an administrator inside its container",
        ),
        Asked::Containers => ("Container list", "Names and state of other containers"),
        Asked::Docker => ("Docker of its own", "It can run containers inside its own"),
        Asked::Graphics => ("GPU", "For video and machine learning"),
        Asked::Home => (
            "Address in your network",
            "Other devices there can reach it directly",
        ),
        Asked::Serial => ("USB serial device", "Such as a radio stick"),
        Asked::ServerDocker => ("Docker of the server", "Full control of the server"),
        Asked::ServerNetwork => (
            "Network of the server",
            "It sees the network traffic of the server",
        ),
        Asked::Tuner => ("TV tuner", "A receiver for television"),
        Asked::Vpn => ("VPN", "It can change its own network"),
    }
}

fn permissions(typed: &Typed) -> Html {
    html! {
        @if !typed.accesses.is_empty() {
            ul class="powers" {
                @for one in &typed.accesses {
                    @let (word, what) = access(one.access);
                    li {
                        span { (word) small { (what) ". In " (one.container) "." } }
                        (remove(&format!("x {} {}", one.container, one.access.as_str()), word, one.gone))
                    }
                }
            }
        }
        p class="mut" { "The app has its own system user and its own network" @if typed.accesses.is_empty() { ", nothing else" } "." }
    }
}

fn health(deploy: &Deploy) -> Html {
    let said = |health: Option<&Health>| match health {
        Some(Health::Http(port, path)) => format!("Answers at port {port}, {path}"),
        Some(Health::Tcp(port)) => format!("Takes connections at port {port}"),
        Some(Health::Run(words)) => words.join(" "),
        Some(Health::Image) => "The check of the image".to_owned(),
        Some(Health::Kept) => "The check that Docker had".to_owned(),
        Some(Health::Running) | None => "Runs without a restart".to_owned(),
    };
    html! {
        ul class="powers" {
            @for one in &deploy.containers {
                li { span { (said(one.health.as_ref())) @if deploy.containers.len() > 1 { small { (one.name) } } } }
            }
        }
    }
}

fn picture(scene: &Scene<'_>, at: Placed<'_>) -> Html {
    let inner = html! {
        div class="iconrow" {
            (scene.app_tile(at, true))
            (go("Change icon", None, &format!("{}/icon", at.address()), Look::Outlined))
        }
    };
    html! { div { (part("Icon", "Shown on these pages only. Needs no approval.", inner)) } }
}

/// The end of the app, the last part of the page and outside of its form.
fn ends(scene: &Scene<'_>, at: Placed<'_>) -> Html {
    let (app, node) = (&at.app.name, &at.node.name);
    let count = at.app.containers.len();
    let gone = if count == 1 {
        "its container is deleted".to_owned()
    } else {
        format!("its {count} containers are deleted")
    };
    let data = match at.app.data_mb {
        0 => String::new(),
        mb => format!(" You choose whether {} of data is kept.", size(mb)),
    };
    let to = format!("{}/remove", at.address());
    let button = if at.node.reporting(scene.now) {
        press(Act::RemoveApp, Look::Outlined, &scene.form(&to, ""), app)
    } else {
        held(
            Act::RemoveApp,
            Look::Outlined,
            app,
            &format!("{node} is offline"),
        )
    };
    part(
        "Remove app",
        &format!("{app} goes offline, and {gone}.{data}"),
        button,
    )
}

pub(crate) fn page(scene: &Scene<'_>, at: Placed<'_>, page: &Page<'_>) -> Html {
    let (app, node) = (&at.app.name, &at.node.name);
    let live = at.node.reporting(scene.now);
    let head = top(scene, at, "Settings");
    let (base, typed, kept, moved, wrong) = match page {
        Page::Open {
            base,
            typed,
            kept,
            moved,
            wrong,
        } => (base, typed, *kept, *moved, *wrong),
        Page::Closed(why) => {
            let words = match why {
                Closed::NoApproval => {
                    "Horizon has no approval of this app that this version can read."
                }
                Closed::Folders => {
                    "It has files or folders, and this version cannot change such an app yet."
                }
            };
            return html! {
                (head)
                (note(Weight::Plain, &format!("The settings of {app} cannot be changed here"), html! { p { (words) } }, html! {}))
                (picture(scene, at))
                (ends(scene, at))
            };
        }
    };
    let rule = at.rule();
    let needed = rule.is_some_and(|rule| rule.memory_named);
    let used = live.then(|| at.app.memory_mb()).filter(|used| *used > 0);
    html! {
        (head)
        @if moved {
            (note(Weight::Warn, &format!("{app} was changed after you had begun"), html! { p { "Your changes are kept, and stand here in what holds now. Look at all of them again." } }, html! {}))
        }
        @if wrong {
            (note(Weight::Bad, "Your changes were not saved", html! { p { "One of the fields below needs a correction." } }, html! {}))
        }
        (picture(scene, at))
        form class="settings" method="post" action=(format!("{}/settings", at.address())) {
            input type="hidden" name="csrf" value=(scene.csrf());
            input type="hidden" name="approval" value=(hex(&base.digest));
            // The Enter key presses the first button of a form. It only saves.
            button type="submit" class="hid" name="do" value="save" tabindex="-1" aria-hidden="true" { "Save draft" }
            (part("Environment variables", "Set when the app starts. Passwords cannot be set here yet, because Horizon could read them.", variables(typed)))
            (part("Memory limit", "The server restarts the app when it uses more.", memory(typed, used, needed)))
            (part("Updates", "Only versions that you allowed.", updates(typed, rule)))
            (part("Permissions", &format!("Limited by the policy of {node}."), permissions(typed)))
            (part("Health check", "Decides whether a new version stays.", health(&base.deploy)))
            div class=(if kept { "changes on" } else { "changes" }) {
                p { @if kept { b { "Draft. " } } span { "Nothing changes until you approve it with your security key. The app then restarts." } }
                div class="acts" {
                    @if kept { (submits(Act::Discard, Look::Plain)) }
                    (submits(Act::Draft, Look::Outlined))
                    @if live { (submits(Act::Continue, Look::Main)) }
                    @else { (held(Act::Continue, Look::Main, app, &format!("{node} is offline"))) }
                }
            }
        }
        (ends(scene, at))
    }
}
