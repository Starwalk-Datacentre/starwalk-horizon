//! The server pages (the Servers, Server, AddServer and RemoveServer boards): every server and its last report,
//! how to add one, and cutting one off. What they show of a server is its own signed report, which Horizon
//! checked. That is not the same as you checking it, so the pages say who checked (C6 9).

use sw_ui::{
    Button, Field, Html, Icon, Tone, banner, card, card_flush, cmd, dot_pill, field, html, icon,
    kv, link, page_head, pill, rail, submit, table,
};

use super::Node;
use super::home::chart;
use super::image;
use super::people::csrf_field;
use super::proposals::short_digest;
use crate::seen::{App, Report};
use crate::session::hex;

/// The release this Horizon is of, where its `sw` is.
const SW_RELEASE: &str = concat!(
    "https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/tag/v",
    env!("CARGO_PKG_VERSION")
);

/// What the list shows.
#[derive(Debug)]
pub(crate) struct Fleet<'a> {
    pub now: u64,
    /// Only an Admin adds and removes a server.
    pub admin: bool,
    pub nodes: &'a [Node],
}

/// What a server's page shows.
#[derive(Debug)]
pub(crate) struct Shown<'a> {
    pub now: u64,
    pub admin: bool,
    pub node: &'a Node,
    /// The pinned report key, as OpenSSH writes a fingerprint.
    pub key: &'a str,
    /// Who added it, and when.
    pub added_by: &'a str,
    pub added: u64,
}

/// The state of a server as a pill.
pub(crate) fn state(node: &Node, now: u64) -> Html {
    if node.cut {
        dot_pill("Cut off", Tone::Mute)
    } else if node.reporting(now) {
        match node.report.as_ref().map(|r| r.state.as_str()) {
            Some("ok") => dot_pill("Reporting", Tone::Ok),
            _ => dot_pill("Needs attention", Tone::Warn),
        }
    } else if let Some(at) = node.last {
        dot_pill(
            &format!("Silent since {}", crate::time::when(at, now)),
            Tone::Bad,
        )
    } else {
        dot_pill("Waiting for the first report", Tone::Warn)
    }
}

fn percent(report: Option<&Report>, of: fn(&Report) -> u32) -> Html {
    html! {
        @if let Some(report) = report { span class="mono" { (of(report)) "%" } }
        @else { span class="dim" { "no data" } }
    }
}

fn row(node: &Node, now: u64) -> Vec<Html> {
    let report = if node.cut { None } else { node.report.as_ref() };
    let name = html! { a href=(format!("/servers/{}", node.name)) { b { (node.name) } } };
    let apps = html! {
        @if let Some(report) = report { span class="mono" { (report.apps.len()) } }
        @else { span class="dim" { "no data" } }
    };
    let policy = html! {
        @if let Some(report) = report { span class="mono" { "v" (report.policy_version) } }
        @else { span class="dim" { "unknown" } }
    };
    let last = html! {
        @if let Some(at) = node.last { span class="mono mut" { (crate::time::when(at, now)) } }
        @else { span class="dim" { "never" } }
    };
    vec![
        name,
        state(node, now),
        percent(report, |r| r.cpu_percent),
        percent(report, |r| r.memory_percent),
        percent(report, |r| r.disk_percent),
        apps,
        policy,
        last,
    ]
}

pub(crate) fn list(f: &Fleet<'_>) -> Html {
    let enrolled: Vec<&Node> = f.nodes.iter().filter(|n| !n.cut).collect();
    let reporting = enrolled.iter().filter(|n| n.reporting(f.now)).count();
    let cut = f.nodes.len().saturating_sub(enrolled.len());
    let head = page_head(
        "Infrastructure",
        "Servers",
        "Servers connect out to Horizon with their own certificates. Horizon never connects to them, and holds no key that could.",
        html! { @if f.admin { (link("Add a server", "/add-server", Button::Primary)) } },
    );
    if f.nodes.is_empty() {
        return html! {
            (head)
            div class="empty" {
                (icon(Icon::Server))
                h2 { "No servers yet" }
                p { "Add a server from your own computer. Horizon never connects to it, so there is nothing to open here." }
                (cmd("sw node add you@10.0.0.7 --name app-1"))
                @if f.admin { (link("Add a server", "/add-server", Button::Primary)) }
            }
        };
    }
    let facts = kv(&[
        (
            "Reporting",
            html! { span class="mono" { (reporting) " of " (enrolled.len()) } },
        ),
        ("Cut off", html! { span class="mono" { (cut) } }),
        (
            "Connections",
            html! { "Each server connects out to Horizon" },
        ),
    ]);
    let rows: Vec<Vec<Html>> = f.nodes.iter().map(|n| row(n, f.now)).collect();
    html! {
        (head)
        div class="row row-stretch" {
            div class="grow-3 stack" {
                (card("Fleet map", "Each line is a session that a server opened", Some(Icon::Server), html! {}, "", html! { (chart(f.nodes)) }))
            }
            div class="grow-2 stack" {
                (card("Fleet facts", "", Some(Icon::Log), html! {}, "", facts))
            }
        }
        (card_flush("All servers", &format!("{} enrolled", enrolled.len()), Icon::Server, table(
            &["Server", "Status", "CPU", "Memory", "Disk", "Apps", "Policy", "Last report"],
            &rows,
        )))
    }
}

/// What is wrong, when a server says something is.
fn state_words(state: &str) -> Option<(&'static str, &'static str)> {
    match state {
        "ok" => None,
        "quarantine" => Some((
            "This server lost its state",
            "It refuses every change for a while, so that an old approval cannot be played again.",
        )),
        "policy_invalid" => Some((
            "Its policy file is not valid",
            "It works with the last good policy. Root on that server has to fix the file.",
        )),
        "no_policy" => Some((
            "This server has no policy",
            "It refuses every change until root on that server gives it one.",
        )),
        _ => Some((
            "This server says something is wrong",
            "Horizon does not know this state. Update Horizon.",
        )),
    }
}

fn apps_table(node: &str, apps: &[App], now: u64) -> Html {
    let rows: Vec<Vec<Html>> = apps
        .iter()
        .map(|app| {
            let tone = match app.state.as_str() {
                "running" => Tone::Ok,
                "starting" => Tone::Info,
                "unhealthy" => Tone::Warn,
                "failed" => Tone::Bad,
                _ => Tone::Mute,
            };
            vec![
                html! { a href=(format!("/apps/{node}/{}", app.name)) { b { (app.name) } } div class="small mono dim" { (app.environment) } },
                pill(&app.state, tone),
                image(app),
                html! { span class="mono" { (app.generation) } },
                html! { span class="mono" { (app.restarts) } },
                html! { span class="mono mut" { (crate::time::when(app.since, now)) } },
            ]
        })
        .collect();
    table(
        &["App", "State", "Image", "Version", "Restarts", "Since"],
        &rows,
    )
}

fn facts_of(report: &Report, now: u64) -> Html {
    let (major, minor, patch) = report.agent_version;
    let since = report.time.saturating_sub(u64::from(report.uptime));
    let certificate = if report.cert_expires <= now {
        "ended".to_owned()
    } else {
        match (report.cert_expires - now) / 86_400 {
            0 => "ends today".to_owned(),
            1 => "ends in 1 day".to_owned(),
            days => format!("ends in {days} days"),
        }
    };
    let source = match report.policy_source.as_str() {
        "bundle" => "from a bundle",
        "local" => "the file on the server",
        _ => "none",
    };
    kv(&[
        ("Operating system", html! { (report.os) }),
        ("Architecture", html! { (report.arch) }),
        ("Kernel", html! { (report.kernel) }),
        ("Runtime", html! { (report.runtime) }),
        ("Agent", html! { (major) "." (minor) "." (patch) }),
        ("Up since", html! { (crate::time::when(since, now)) }),
        (
            "Clock",
            html! { @if report.clock_synced { "synchronised" } @else { "not synchronised" } },
        ),
        ("Certificate", html! { (certificate) }),
        (
            "Policy",
            html! { "v" (report.policy_version) ", " (source) " " span class="mono dim" { (short_digest(&hex(&report.policy_digest))) } },
        ),
    ])
}

pub(crate) fn one(s: &Shown<'_>) -> Html {
    let node = s.node;
    let report = node.report.as_ref();
    let subtitle = if node.cut {
        "Horizon takes nothing from it, and sends it nothing.".to_owned()
    } else if let Some(at) = node.last {
        match crate::time::when(at, s.now).as_str() {
            "now" => "It reported just now.".to_owned(),
            when => format!("Its last report came in {when}."),
        }
    } else {
        "It has not reported yet.".to_owned()
    };
    let base = format!("/servers/{}", node.name);
    let actions = html! {
        (state(node, s.now))
        @if s.admin && !node.cut { (link("Remove server", &format!("{base}/remove"), Button::Danger)) }
    };
    let trust = kv(&[
        ("Report key", html! { span class="mono" { (s.key) } }),
        ("Checked by", html! { "Horizon" }),
        (
            "Added",
            html! { "by " (s.added_by) ", " (crate::time::when(s.added, s.now)) },
        ),
    ]);
    html! {
        (page_head("Servers", &node.name, &subtitle, actions))
        @if node.cut {
            (banner(Tone::Warn, "This server is cut off", "Its apps keep running. What it reported before is shown below."))
        } @else if let Some((title, text)) = report.and_then(|r| state_words(&r.state)) {
            (banner(Tone::Warn, title, text))
        } @else if report.is_some_and(|r| r.outdated) {
            (banner(Tone::Warn, "Update this server", "It still has release 0.1.0. Its apps keep running and it goes on reporting, but Horizon sends it nothing to do until it is updated."))
        }
        div class="row row-stretch" {
            div class="grow-3 stack" {
                @if let Some(report) = report {
                    (card("This server", "From its own signed report", Some(Icon::Server), html! {}, "", facts_of(report, s.now)))
                    @if report.apps.is_empty() {
                        div class="empty" {
                            (icon(Icon::Play))
                            p { "Nothing runs on " (node.name) " yet." }
                            (link("Propose a deploy", "/proposals/new", Button::Second))
                        }
                    } @else {
                        (card_flush("Apps on this server", "", Icon::Play, apps_table(&node.name, &report.apps, s.now)))
                    }
                } @else {
                    div class="empty" {
                        (icon(Icon::Server))
                        p { "No report yet. A server sends one every 30 seconds once it is connected." }
                    }
                }
            }
            div class="grow-2 stack" {
                // The load of a server that is cut off is history, and would read as now.
                @if let Some(report) = report.filter(|_| !node.cut) {
                    (card("Load", "", Some(Icon::Log), html! {}, "", kv(&[
                        ("CPU", percent(Some(report), |r| r.cpu_percent)),
                        ("Memory", percent(Some(report), |r| r.memory_percent)),
                        ("Disk", percent(Some(report), |r| r.disk_percent)),
                    ])))
                }
                (card("How it is checked", "", Some(Icon::Shield), html! {}, "", html! {
                    (trust)
                    p class="mut" { "Your sw checks each report against its own copy of this key. On a computer that did not add this server, run " span class="mono" { "sw node pin " (node.name) } " and compare what the server itself prints." }
                }))
                @if !node.cut {
                    (card("Which way it connects", "", Some(Icon::Lock), html! {}, "", html! {
                        p class="mut" { (node.name) " connects out to Horizon. Horizon never connects to it, and holds no key that could log in there." }
                    }))
                }
            }
        }
    }
}

/// The page that says how to add a server. There is nothing to fill in: it happens on the admin's computer.
pub(crate) fn add(admin: bool, agent_port: u16) -> Html {
    let steps = [
        (
            "todo",
            "Connecting over SSH",
            "sw shows the server's host key. Say yes only if it is that server.",
            "",
        ),
        (
            "todo",
            "Checking the server",
            "Linux with systemd, a synchronised clock and Podman, and root or sudo.",
            "",
        ),
        (
            "todo",
            "Installing the agent",
            "From the release that sw checked. It runs without root, with a small helper that has it.",
            "",
        ),
        (
            "todo",
            "Writing the first policy",
            "Your signing key is the only signer. You change it on the server.",
            "",
        ),
        (
            "todo",
            "Enrolling",
            "The server makes its own keys. Only the public halves leave it.",
            "",
        ),
        (
            "todo",
            "Waiting for the first report",
            "sw checks it with the key it read from the server itself.",
            "",
        ),
    ];
    let reach = format!(
        "The server must be able to reach this Horizon on port {agent_port}. Nothing opens on the server."
    );
    html! {
        (page_head("Infrastructure", "Add a server", "Run one command on your own computer. Horizon never connects to the server, so there is nothing to type here.", link("Back to servers", "/servers", Button::Second)))
        @if !admin { (banner(Tone::Info, "Only an Admin adds a server", "You can read the steps. Ask an Admin to run them.")) }
        div class="row row-stretch" {
            div class="grow-3 stack" {
                (card("On your computer", "The server's address and the name you want for it", Some(Icon::Term), html! {}, "", html! {
                    div class="stack-sm" {
                        (cmd("sw node add you@10.0.0.33 --name app-3"))
                        p class="mut" { "sw downloads the release of its own version for the server, checks it, and installs it over your SSH login. With --release FOLDER it uses files that you downloaded. A server that has StarWalk already gets none of this again." }
                        p class="mut" { "You do not have sw yet? Download " code { "sw" } " v" (env!("CARGO_PKG_VERSION")) " for your computer from " a href=(SW_RELEASE) { "the release of this Horizon" } ", and check it against SHA256SUMS." }
                    }
                }))
                (card("What the command does", "", Some(Icon::Play), html! {}, "", rail(&steps)))
            }
            div class="grow-2 stack" {
                (card("Before you start", "", Some(Icon::Lock), html! {}, "", html! { p class="mut" { (reach) } }))
                (card("Host key first", "", Some(Icon::Key), html! {}, "", html! { p class="mut" { "sw asks you about the server's host key before it sends anything to it." } }))
                (card("The policy comes from you", "", Some(Icon::Shield), html! {}, "", html! { p class="mut" { "Your computer writes the first policy. Horizon cannot widen it." } }))
            }
        }
    }
}

/// The page that cuts a server off. It takes access away, so it needs no hardware key, and its name is typed.
pub(crate) fn remove(name: &str, csrf: &str, error: &str) -> Html {
    let base = format!("/servers/{name}");
    let effects = [
        (
            "Its certificates are cancelled",
            "Horizon puts them on the denylist and ends its session within a minute.".to_owned(),
        ),
        (
            "Its apps keep running",
            "Nothing on the server stops. It still refuses anything that was not signed."
                .to_owned(),
        ),
        (
            "The name stays taken",
            "To add it again, an Admin runs sw node add with --replace. Its policy stays as root left it."
                .to_owned(),
        ),
        (
            "Nothing more reaches it from Horizon",
            "A change proposed for it cannot be delivered until it is enrolled again.".to_owned(),
        ),
    ];
    html! {
        (page_head(&format!("{name} · operations"), &format!("Remove {name} from Horizon"), &format!("This cuts {name} off from Horizon. The apps on it keep running."), link("Cancel", &base, Button::Ghost)))
        div class="row row-stretch" {
            div class="grow-3 stack" {
                (card("What removing a server does", "", Some(Icon::Log), html! {}, "", html! {
                    @for (title, text) in &effects {
                        div class="check" { div class="grow" { b { (title) } div class="what" { (text) } } }
                    }
                }))
                (card("Confirm", "", Some(Icon::Cross), html! {}, "card-danger", html! {
                    form method="post" action=(format!("{base}/remove")) class="stack-sm" {
                        (csrf_field(csrf))
                        (field(&Field {
                            name: "confirm",
                            label: "Type the server name to confirm",
                            kind: "",
                            value: "",
                            hint: "This stops a removal made by accident.",
                            error,
                            mono: true,
                            readonly: false,
                            autofocus: false,
                            autocomplete: "",
                        }))
                        div { (submit(&format!("Remove {name} from Horizon"), Button::Danger)) }
                    }
                }))
            }
            div class="grow-2 stack" {
                (card("Without the web", "Root on the Horizon host can do the same", Some(Icon::Term), html! {}, "", html! {
                    (cmd(&format!("sudo swh node revoke {name}")))
                }))
                (card("To add it again", "From your own computer, as an Admin", Some(Icon::Server), html! {}, "", html! {
                    (cmd(&format!("sw node add you@<address> --name {name} --replace")))
                }))
            }
        }
    }
}
