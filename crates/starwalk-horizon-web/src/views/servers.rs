//! The servers (docs/ui-plan.md section 8.4): all of them, one with what it reports, how to add one, and how to
//! disconnect one.

use sw_store::Usage;
use sw_ui::chart::{Chart, meter, spark};
use sw_ui::page::{
    Sign, Weight, block, command, empty, facts, head, many, note, tabs, thing, typed, view_all,
};
use sw_ui::press::{Act, Look, adds, go, submit};
use sw_ui::{Html, Icon, html};

use super::activity::{self, Asked, Event};
use super::app::ranges;
use super::apps::of_server;
use super::events::{self, Decided};
use super::scene::{Scene, on_server, trouble};
use super::{Node, size};
use crate::history::{self, Range};
use crate::seen::Report;
use crate::time::{ago, day, span, when};

/// The release this Horizon is of, where its `sw` is.
const SW_RELEASE: &str = concat!(
    "https://github.com/Starwalk-Datacentre/starwalk-horizon/releases/tag/v",
    env!("CARGO_PKG_VERSION")
);

fn row(scene: &Scene<'_>, node: &Node) -> Html {
    let is = scene.server(node);
    let live = node.reporting(scene.now);
    html! {
        tr role="row" class=(format!("row {}", is.sign.class())) {
            th role="rowheader" scope="row" class="c-name" {
                a href=(format!("/servers/{}", node.name)) { (scene.server_tile(node, false)) span { b { (node.name) } } }
            }
            td role="cell" class="c-state" { (is.cell()) }
            @if let Some(report) = &node.report {
                td role="cell" class="c-cpu" {
                    (spark(&scene.recent(&node.name, None), 40))
                    span { @if live { (report.cpu_percent) "%" } @else { "Unknown" } }
                }
                td role="cell" class="c-mem" {
                    (meter(live.then_some(report.memory_percent)))
                    @if report.more.memory_mb > 0 { small { "of " (size(report.more.memory_mb)) } }
                }
                td role="cell" class="c-disk" {
                    (meter(live.then_some(report.disk_percent)))
                    @if live && report.more.disk_free_mb > 0 { small { (size(report.more.disk_free_mb)) " free" } }
                }
                td role="cell" class="c-apps" { a href=(format!("/apps?server={}", node.name)) { (report.apps.len()) } }
                td role="cell" class="c-sys" { (report.os) small { (report.arch) } }
            } @else {
                td role="cell" class="c-cpu" {} td role="cell" class="c-mem" {} td role="cell" class="c-disk" {}
                td role="cell" class="c-apps" {} td role="cell" class="c-sys" {}
            }
            td role="cell" class="c-acts" { div { @if let Some(lock) = scene.lock(node, Look::Row, "servers") { (lock) } } }
        }
    }
}

pub(crate) fn list(scene: &Scene<'_>) -> Html {
    let add = html! { @if scene.admin { (adds("Add server", "/add-server", Look::Main)) } };
    let all = scene.nodes.len();
    let online = scene
        .nodes
        .iter()
        .filter(|n| n.reporting(scene.now))
        .count();
    let sum = |of: fn(&Report) -> u32| {
        scene
            .nodes
            .iter()
            .filter_map(|n| n.report.as_ref())
            .map(of)
            .fold(0_u32, u32::saturating_add)
    };
    let (cores, memory) = (sum(|r| r.more.cores), sum(|r| r.more.memory_mb));
    let line = html! {
        @if all == 0 { "Any Linux server with SSH access works." }
        @else {
            @if online == all { (many(all, "server")) " online." } @else { (online) " of " (many(all, "server")) " online." }
            @if cores > 0 { " " (many(usize::try_from(cores).unwrap_or(0), "core")) ", " (size(memory)) " memory." }
        }
    };
    html! {
        (head("Servers", line, add))
        @if all == 0 {
            (empty("No servers yet", html! {
                p { "You add a server from your own computer. Horizon never connects to it." }
                (command("sw node add you@10.0.0.7 --name app-1"))
            }))
        } @else {
            table class="tbl" role="table" {
                thead role="rowgroup" { tr role="row" {
                    @for (word, class) in [("Name", "c-name"), ("Status", "c-state"), ("CPU (1h)", "c-cpu"), ("Memory", "c-mem"), ("Disk", "c-disk"), ("Apps", "c-apps"), ("System", "c-sys")] {
                        th role="columnheader" scope="col" class=(class) { (word) }
                    }
                    th role="columnheader" class="c-acts" { span class="hid" { "Actions" } }
                } }
                tbody role="rowgroup" { @for node in &scene.nodes { (row(scene, node)) } }
            }
        }
        @if !scene.gone.is_empty() {
            (block("Disconnected", html! {}, html! {
                p class="mut" {
                    @for (at, name) in scene.gone.iter().enumerate() { @if at > 0 { ", " } a href=(format!("/servers/{name}")) { (name) } }
                }
            }))
        }
    }
}

/// What a server's page shows beside its report.
#[derive(Debug)]
pub(crate) struct Shown<'a> {
    pub node: &'a Node,
    /// The pinned report key, as OpenSSH writes a fingerprint.
    pub key: &'a str,
    /// Who added it, and when.
    pub added_by: &'a str,
    pub added: u64,
    /// Where servers reach Horizon.
    pub horizon: (&'a str, u16),
    /// It is the machine that Horizon runs on.
    pub here: bool,
}

/// What to check for a server that is silent, in this order.
fn silent(s: &Shown<'_>, last: u64, now: u64) -> Html {
    let (host, port) = s.horizon;
    let ssh = |line: &str| {
        if s.here {
            line.to_owned()
        } else {
            format!("ssh you@<address> {line}")
        }
    };
    note(
        Weight::Bad,
        &format!("Offline for {}", span(now.saturating_sub(last))),
        html! {
            p { "Its last report came " (when(last, now)) ". Its apps may still be running. Horizon never connects to a server, so check from your side:" }
            ol class="how" {
                li { "The server is running." }
                li { "The agent is running." (command(&ssh("systemctl status starwalk-node"))) }
                li { "The server can reach Horizon." (command(&ssh(&format!("nc -zv {host} {port}")))) }
            }
        },
        html! {},
    )
}

/// How an agent of 0.1.0 is updated.
fn update(s: &Shown<'_>) -> Html {
    note(
        Weight::Warn,
        "The agent is outdated",
        html! {
            p { "Its apps keep running and it goes on reporting. Horizon cannot start or stop them until the agent is updated." }
            @if s.here {
                (command("sudo /opt/starwalk/current/bin/starwalk-node-priv install /opt/starwalk/current/bin"))
            } @else {
                p { "On your computer, after " code { "sw login" } ":" }
                (command(&format!("sw node add you@<address> --name {} --replace", s.node.name)))
            }
        },
        html! {},
    )
}

/// What is the case with this server, when something is.
fn notes(scene: &Scene<'_>, s: &Shown<'_>) -> Html {
    let (node, now) = (s.node, scene.now);
    if node.cut {
        return note(
            Weight::Plain,
            "Disconnected",
            html! {
                p { "Horizon takes nothing from this server and sends it nothing. Its apps keep running. To connect it again:" }
                (command(&format!("sw node add you@<address> --name {} --replace", node.name)))
            },
            html! {},
        );
    }
    let Some(last) = node.last else {
        return note(
            Weight::Plain,
            "No report yet",
            html! { p { "A server sends a report every 30 seconds once it is connected." } },
            html! {},
        );
    };
    if !node.reporting(now) {
        return silent(s, last, now);
    }
    let Some(report) = &node.report else {
        return html! {};
    };
    html! {
        @if let Some(since) = report.more.locked {
            (note(Weight::Warn, &format!("Locked since {}", crate::time::since(since, now)), html! {
                p { "Actions from Horizon are blocked. All apps keep running. Root unlocks it on the server:" }
                (command("sudo swn unlock"))
            }, html! {}))
        }
        @if let Some((title, what)) = trouble(&report.state) {
            (note(Weight::Warn, &format!("{} {title}", node.name), html! { p { (what) } }, html! {}))
        }
        @if report.outdated { (update(s)) }
    }
}

fn usage(scene: &Scene<'_>, node: &Node, report: &Report, range: Range) -> Html {
    let live = node.reporting(scene.now);
    let series = scene.series(&node.name, None, range);
    let axis = range.axis(scene.now);
    let figure = |name: &str, what: String, now: u32, of: fn(&Usage) -> u32| {
        let spots = history::spots(&series, range, scene.now, of);
        html! {
            figure {
                figcaption {
                    span { (name) @if !what.is_empty() { small { (what) } } }
                    b { @if live { (now) "%" } @else { "Unknown" } }
                }
                (Chart {
                    spots: &spots,
                    top: 100,
                    show: &|v| format!("{v}%"),
                    axis: &axis,
                    tall: true,
                    say: &format!("{name} of {} over {}", node.name, range.said()),
                }.draw())
            }
        }
    };
    let more = &report.more;
    let or_none = |known: bool, words: String| if known { words } else { String::new() };
    let cores = many(usize::try_from(more.cores).unwrap_or(0), "core");
    let inner = html! {
        div class="pair three" {
            (figure("CPU", or_none(more.cores > 0, cores), report.cpu_percent, |u| u.cpu))
            (figure("Memory", or_none(more.memory_mb > 0, size(more.memory_mb)), report.memory_percent, |u| u.memory))
            (figure("Disk", or_none(more.disk_free_mb > 0, format!("{} free", size(more.disk_free_mb))), report.disk_percent, |u| u.disk))
        }
    };
    block(
        "Usage",
        ranges(range, &format!("/servers/{}", node.name)),
        inner,
    )
}

fn details(s: &Shown<'_>, now: u64) -> Html {
    let mut list = Vec::new();
    if let Some(report) = &s.node.report {
        let (major, minor, patch) = report.agent_version;
        let more = &report.more;
        list.push(("System", html! { (report.os) }));
        list.push(("Kernel", html! { (report.kernel) ", " (report.arch) }));
        if more.cores > 0 {
            let cores = many(usize::try_from(more.cores).unwrap_or(0), "core");
            list.push((
                "Hardware",
                html! { (cores) ", " (size(more.memory_mb)) " memory" },
            ));
        }
        list.push(("Runtime", html! { (report.runtime) }));
        list.push(("Agent", html! { (major) "." (minor) "." (patch) }));
        list.push((
            "Up since",
            html! {
                (when(report.time.saturating_sub(u64::from(report.uptime)), now))
            },
        ));
        list.push((
            "Clock",
            html! { @if report.clock_synced { "In sync" } @else { "Not synchronised" } },
        ));
        list.push((
            "Certificate",
            html! {
                @if report.cert_expires <= now { "Expired" }
                @else { "Expires " (day(report.cert_expires, now)) ", renews automatically" }
            },
        ));
        list.push((
            "Policy",
            html! {
                a href=(format!("/servers/{}/policy", s.node.name)) { "Version " (report.policy_version) }
                (match report.policy_source.as_str() {
                    "bundle" => ", from a signed bundle",
                    "local" => ", set on the server",
                    _ => "",
                })
            },
        ));
    }
    list.push(("Added by", html! { (s.added_by) ", " (when(s.added, now)) }));
    list.push(("Report key", html! { code { (s.key) } }));
    facts(&list)
}

pub(super) fn top(scene: &Scene<'_>, node: &Node, here: &str) -> Html {
    let is = scene.server(node);
    let base = format!("/servers/{}", node.name);
    let line = html! {
        @if let Some(report) = &node.report {
            (report.os)
            @if node.reporting(scene.now) { ", up " (span(u64::from(report.uptime))) }
            @if let Some(at) = node.last { ", last report " (ago(at, scene.now)) }
        } @else { "Added to Horizon, not seen yet" }
    };
    let acts = html! {
        @if !node.cut {
            @if let Some(lock) = scene.lock(node, Look::Outlined, "server") { (lock) }
            @if scene.admin { (go("Disconnect", Some(Icon::Unplug), &format!("{base}/remove"), Look::Plain)) }
        }
    };
    let pill = if is.sign == Sign::Good {
        sw_ui::page::state_pill(is.sign, is.word)
    } else {
        is.pill()
    };
    let (policy, activity) = (format!("{base}/policy"), format!("{base}/activity"));
    html! {
        (thing(scene.changeable(scene.server_tile(node, true), node, &base), &node.name, pill, line, acts))
        (tabs(&[
            ("Overview", &base, here == "Overview"),
            ("Policy", &policy, here == "Policy"),
            ("Activity", &activity, here == "Activity"),
        ]))
    }
}

pub(crate) fn one(scene: &Scene<'_>, s: &Shown<'_>, decided: &[Decided], range: Range) -> Html {
    let node = s.node;
    let base = format!("/servers/{}", node.name);
    html! {
        (top(scene, node, "Overview"))
        (notes(scene, s))
        (scene.requested(&node.name, None))
        div class="split" {
            div {
                @if let Some(report) = &node.report {
                    (usage(scene, node, report, range))
                    (block("Apps", html! {
                        @if !node.cut && scene.writer && !report.outdated && node.reporting(scene.now) { a class="more" href=(format!("/add-app?server={}", node.name)) { "Add app" } " " }
                        @if !node.cut && !report.apps.is_empty() { (view_all(&format!("/apps?server={}", node.name), "apps")) } }, html! {
                        @if report.apps.is_empty() { p class="none" { "No app runs on " (node.name) " yet." } }
                        @else { (of_server(scene, on_server(node).collect())) }
                    }))
                }
                (block("Recent activity", view_all(&format!("{base}/activity"), "activity"), events::list(decided, scene.now)))
            }
            aside {
                (block("Details", html! {}, details(s, scene.now)))
                (block("Verify its reports", html! {}, html! {
                    p class="mut" { "Horizon checks every report with the key above. To check them on your own computer, pin the key there:" }
                    (command(&format!("sw node pin {}", node.name)))
                }))
            }
        }
    }
}

pub(crate) fn activity(scene: &Scene<'_>, node: &Node, decided: &[Decided], asked: &Asked) -> Html {
    let events: Vec<Event<'_>> = decided.iter().map(Event::Done).collect();
    let page = format!("/servers/{}/activity", node.name);
    html! { (top(scene, node, "Activity")) (activity::list(&events, asked, &page, (false, scene.opens()), html! {}, scene.now)) }
}

/// The page that says how to add a server. There is nothing to fill in: it happens on the admin's computer.
pub(crate) fn add(admin: bool, address: &str, port: u16) -> Html {
    let steps = [
        (
            "Connect over SSH",
            "sw shows the host key of the server. Confirm it only if it is that server.",
        ),
        (
            "Check the server",
            "Linux with systemd, a synchronised clock and Podman, and root or sudo.",
        ),
        (
            "Install the agent",
            "It runs without root, with a small helper that has it.",
        ),
        (
            "Write the first policy",
            "Your security key approves apps, and the daily buttons are on. Root can change it on the server.",
        ),
        (
            "Connect it",
            "The server makes its own keys, and only the public halves leave it.",
        ),
    ];
    html! {
        (head("Add server", html! { "You run one command on your own computer. Horizon never connects to the server." }, html! {}))
        @if !admin { (note(Weight::Plain, "Only an Admin adds a server", html! { p { "Ask an Admin to run the command." } }, html! {})) }
        div class="split" {
            div {
                (block("On your computer", html! {}, html! {
                    p class="mut" { "With the address of the server and a name for it:" }
                    (command("sw node add you@10.0.0.33 --name app-3"))
                    p class="mut" { "Without sw: download version " (env!("CARGO_PKG_VERSION")) " from " a href=(SW_RELEASE) { "the release of this Horizon" } " and check it against SHA256SUMS." }
                }))
                (block("What it does", html! {}, html! {
                    ol class="how" { @for (title, what) in steps { li { b { (title) ". " } (what) } } }
                }))
            }
            aside {
                (block("Requirements", html! {}, facts(&[
                    ("Server", html! { "Linux with systemd" }),
                    ("Access", html! { "SSH, as root or with sudo" }),
                    ("Network", html! { "It must reach " code { (address) ":" (port) } ". No port opens on it." }),
                ])))
            }
        }
    }
}

/// The page that disconnects a server. Its name is typed, because this cannot be taken back with a button.
pub(crate) fn remove(name: &str, apps: Option<usize>, csrf: &str, error: &str) -> Html {
    let base = format!("/servers/{name}");
    let line = html! {
        "Removes the server from Horizon. "
        @match apps {
            None => { "What runs on it keeps running." }
            Some(0) => { "No app runs on it." }
            Some(1) => { "Its app keeps running." }
            Some(n) => { "Its " (n) " apps keep running." }
        }
    };
    html! {
        (head(&format!("Disconnect {name}"), line, html! {}))
        div class="split" {
            div {
                form method="post" action=(format!("{base}/remove")) {
                    input type="hidden" name="csrf" value=(csrf);
                    (typed(html! { "Type " code { (name) } " to confirm" }, "confirm", "", error))
                    div class="acts" {
                        (submit(Act::Disconnect, Look::Main))
                        (go("Cancel", None, &base, Look::Plain))
                    }
                }
            }
            aside {
                (block("What happens", html! {}, html! {
                    ol class="how" {
                        li { "Its certificate is revoked. The agent can no longer connect." }
                        li { "Its apps can no longer be managed from Horizon. Root still can, on the server, with " code { "swn" } "." }
                        li { "The name stays reserved. To connect it again, add it with " code { "--replace" } "." }
                    }
                }))
                (block("Without the web", html! {}, html! {
                    p class="mut" { "Root on the machine of Horizon can do the same:" }
                    (command(&format!("sudo swh node revoke {name}")))
                }))
            }
        }
    }
}
