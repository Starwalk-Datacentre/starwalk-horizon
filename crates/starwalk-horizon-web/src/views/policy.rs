//! The policy of a server: what a click from Horizon may do there, and what a person may allow with a security key.

use sw_docs::v2::policy::{Access, Click, Environment, Rights, Set};
use sw_docs::v2::report::Trouble;
use sw_ui::page::{Weight, block, choose, command, empty, facts, head, many, note, thing, tile};
use sw_ui::press::{Look, go};
use sw_ui::{Html, Icon, html, icon};

use super::Node;
use super::scene::{Scene, trouble};
use super::servers::top;
use super::short_digest;
use crate::seen::{DockerRule, Report, Rules};
use crate::session::hex;
use crate::time::{ago, when};

/// A policy that Horizon was given for this server, signed by its owners.
#[derive(Clone, Debug)]
pub(crate) struct Sent {
    pub version: u32,
    pub digest: Option<[u8; 32]>,
    pub by: String,
    pub at: u64,
    pub text: String,
}

fn source(report: &Report) -> &'static str {
    match report.policy_source.as_str() {
        "bundle" => "From a signed bundle",
        "local" => "Set on the server",
        _ => "None",
    }
}

const fn troubled(why: Trouble) -> &'static str {
    match why {
        Trouble::Limit => " takes no more requests from this server for now.",
        Trouble::Gone => " no longer has an image that this server asked for.",
        Trouble::Timeout => " does not answer this server.",
    }
}

const fn level(set: Option<Set>) -> &'static str {
    match set {
        Some(Set::Normal) => "Normal",
        Some(Set::Careful) => "Careful",
        Some(Set::Strict) => "Strict",
        None => "Custom",
    }
}

/// One line of the policy.
struct Rule {
    on: bool,
    title: String,
    what: String,
}

fn rule(on: bool, title: &str, what: impl Into<String>) -> Rule {
    Rule {
        on,
        title: title.to_owned(),
        what: what.into(),
    }
}

/// The colour is not alone: a tick or a cross, and a word for who cannot see them.
fn rules(list: &[Rule]) -> Html {
    html! {
        ul class="rules" {
            @for rule in list {
                li class=(if rule.on { "" } else { "no" }) {
                    (icon(if rule.on { Icon::Check } else { Icon::Cross }))
                    span {
                        span class="hid" { @if rule.on { "Allowed: " } @else { "Not allowed: " } }
                        (rule.title) small { (rule.what) }
                    }
                }
            }
        }
    }
}

/// `a, b and c`.
fn and(list: &[&str]) -> String {
    match list {
        [] => String::new(),
        [one] => (*one).to_owned(),
        [most @ .., last] => format!("{} and {last}", most.join(", ")),
    }
}

/// `Start, stop and restart`.
fn sentence(words: &[&str]) -> String {
    let all = and(words);
    let mut chars = all.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// What a click may do. The limits are those of C2 9.3.
fn clicks(of: &Environment) -> Vec<Rule> {
    const TOUCH: &str = "Needs an approval with a security key";
    let daily = [
        (Click::Start, "start"),
        (Click::Stop, "stop"),
        (Click::Restart, "restart"),
    ];
    let words = |on: bool| -> Vec<&str> {
        daily
            .iter()
            .filter(|(click, _)| of.clicks.contains(click) == on)
            .map(|(_, word)| *word)
            .collect()
    };
    let mut list = Vec::new();
    for (on, what) in [
        (true, "Up to 10 actions in 10 minutes for each app"),
        (false, TOUCH),
    ] {
        let words = words(on);
        if !words.is_empty() {
            list.push(rule(on, &sentence(&words), what));
        }
    }
    let wait = match of.wait_days_min {
        0 => "In the version line that was approved".to_owned(),
        days => format!(
            "In the version line that was approved, {} after its release at the earliest",
            many(usize::try_from(days).unwrap_or(0), "day")
        ),
    };
    for (click, title, what) in [
        (Click::Update, "Update", wait.as_str()),
        (Click::Undo, "Roll back", "To the version before"),
        (
            Click::Backup,
            "Back up",
            "A copy of the data, on the server",
        ),
    ] {
        let on = of.clicks.contains(&click);
        list.push(rule(on, title, if on { what } else { TOUCH }));
    }
    list.push(rule(
        true,
        "Lock the server",
        "Always allowed. Only root unlocks it, on the server",
    ));
    list
}

fn access(of: &Environment, rules: &Rules, which: Access) -> Rule {
    let on = of.accesses.contains(&which);
    let devices = and(&rules.devices.iter().map(String::as_str).collect::<Vec<_>>());
    let (title, what) = match which {
        Access::Home => (
            "Address in the local network",
            "The app gets one of its own",
        ),
        Access::Open => (
            "Open to the local network",
            "Computers in the same network can open an app's page",
        ),
        Access::Vpn => ("VPN", "An own network interface for the tunnel"),
        Access::Device if devices.is_empty() => ("Devices", "No device is listed in the policy"),
        Access::Device => ("Devices", devices.as_str()),
        Access::Containers => ("Container list", "Names and status of other containers"),
        Access::Docker => (
            "Docker inside the app",
            "Separate from the Docker of the server",
        ),
        Access::AllRights => (
            "Privileged containers",
            "On the server the app stays an ordinary user",
        ),
        Access::ServerNetwork => ("Host network", "Sees all network traffic of the server"),
        Access::ServerDocker => ("Docker socket", "Full control of the server"),
    };
    let what = if on {
        what
    } else if matches!(which, Access::ServerNetwork | Access::ServerDocker) {
        "Disabled. Only root can enable it, on the server"
    } else {
        "Disabled"
    };
    rule(on, title, what)
}

/// What a person may allow.
fn approvals(of: &Environment, rules: &Rules) -> Vec<Rule> {
    let names = |list: &[String]| and(&list.iter().map(String::as_str).collect::<Vec<_>>());
    let mut signers = match of.signers {
        1 => "One approval".to_owned(),
        n => format!("{n} approvals, from different users"),
    };
    if of.verify_required {
        signers.push_str(", each with a PIN or a fingerprint");
    }
    let mut list = vec![
        rule(true, "Add, change and remove apps", signers),
        rule(
            !rules.registries.is_empty(),
            "Images",
            if rules.registries.is_empty() {
                "No registry is listed in the policy".to_owned()
            } else {
                format!("From {}", names(&rules.registries))
            },
        ),
        rule(
            !of.lend.is_empty(),
            "Host folders",
            if of.lend.is_empty() {
                "Disabled".to_owned()
            } else {
                format!("Inside {}", names(&of.lend))
            },
        ),
        rule(
            of.rights == Rights::Usual,
            "Linux capabilities",
            match of.rights {
                Rights::Usual => "The usual set of a container",
                Rights::None => "Disabled",
            },
        ),
    ];
    list.extend(
        [
            Access::Open,
            Access::Home,
            Access::Vpn,
            Access::Device,
            Access::Containers,
            Access::Docker,
            Access::AllRights,
            Access::ServerNetwork,
            Access::ServerDocker,
        ]
        .map(|which| access(of, rules, which)),
    );
    list
}

fn levels(of: &Environment) -> Html {
    let set = of.set();
    let list = [
        (
            Some(Set::Normal),
            "One approval for apps and permissions. Daily actions need none.",
        ),
        (
            Some(Set::Careful),
            "Like Normal, and every update needs an approval.",
        ),
        (
            Some(Set::Strict),
            "Every action needs an approval. Two for apps and permissions.",
        ),
        (None, "Some rules differ from the three levels."),
    ];
    html! {
        ul class="sets" {
            @for (one, what) in list.into_iter().filter(|(one, _)| one.is_some() || set.is_none()) {
                li class=[(one == set).then_some("on")] aria-current=[(one == set).then_some("true")] { b { (level(one)) } small { (what) } }
            }
        }
    }
}

fn about(report: &Report, now: u64) -> Html {
    let mut list = vec![
        ("Version", html! { (report.policy_version) }),
        ("Source", html! { (source(report)) }),
        (
            "Digest",
            html! { code { (short_digest(&hex(&report.policy_digest))) } },
        ),
    ];
    if let Some(rules) = &report.more.rules {
        let docker = match &rules.docker {
            DockerRule::None => None,
            DockerRule::Hidden => Some("Installed, not shown to Horizon".to_owned()),
            DockerRule::Shown(environment) => {
                Some(format!("Shown, with the rules of {environment}"))
            }
        };
        if let Some(docker) = docker {
            list.push(("Docker", html! { (docker) }));
        }
    }
    if let Some(longest) = report.max_validity {
        list.push((
            "Approvals",
            html! { "Valid for up to " (crate::time::span(u64::from(longest))) },
        ));
    }
    list.push(("Reported", html! { (ago(report.time, now)) }));
    facts(&list)
}

fn bundles(report: Option<&Report>, sent: &[Sent], now: u64) -> Html {
    block(
        "Signed bundles",
        html! {},
        html! {
            @for one in sent {
                details class="doc" {
                    summary {
                        span { "Version " (one.version) small { "Sent by " (one.by) ", " (when(one.at, now)) } }
                        @if let Some(report) = report {
                            em {
                                @if one.digest == Some(report.policy_digest) { "In force" }
                                @else if one.version > report.policy_version { "Not in force yet" }
                                @else { "Not in force" }
                            }
                        }
                        (icon(Icon::Down))
                    }
                    pre tabindex="0" { (one.text) }
                }
            }
        },
    )
}

fn in_force(
    node: &Node,
    report: &Report,
    rules: &Rules,
    asked: &str,
    sent: &[Sent],
    now: u64,
) -> Html {
    let of = rules
        .environments
        .iter()
        .find(|of| of.name == asked)
        .or(rules.environments.first());
    let Some(of) = of else {
        return html! {
            (empty("No environment", html! { p { "The policy names none, so no app can run on " (node.name) "." } }))
        };
    };
    let list: Vec<_> = rules
        .environments
        .iter()
        .map(|one| {
            let to = super::address(
                &format!("/servers/{}/policy", node.name),
                &[("environment", one.name.clone())],
            );
            (one.name.as_str(), None, to, one.name == of.name)
        })
        .collect();
    let other = if of.set() == Some(Set::Normal) {
        "careful"
    } else {
        "normal"
    };
    html! {
        @if list.len() > 1 { div class="tools" { (choose("Environment", &list)) } }
        div class="split" {
            div {
                (block("Allowed from Horizon", html! {}, html! {
                    p class="mut lead" { "No approval needed. These actions add no permissions and lose no data." }
                    (self::rules(&clicks(of)))
                }))
                (block("Requires approval", html! {}, html! {
                    p class="mut lead" { "With a security key. The server checks it, not Horizon." }
                    (self::rules(&approvals(of, rules)))
                    @if of.memory_named { p class="under" { "Every app needs a memory limit." } }
                    @for one in &rules.trouble { p class="under" { (one.registry) (troubled(one.trouble)) } }
                }))
                @if !sent.is_empty() { (bundles(Some(report), sent, now)) }
            }
            aside {
                (block("Policy level", html! {}, levels(of)))
                (block("Change policy", html! {}, html! {
                    p class="mut" { "Horizon can only display it. Root changes it on the server itself. A bundle signed by the owners can change it too, and never allows more actions or access." }
                    (command(&format!("sudo swn rules set {} {other}", of.name)))
                    p class="mut" { "All rules, and who may approve:" }
                    (command("sudo swn rules show"))
                }))
                (block("Details", html! {}, about(report, now)))
            }
        }
    }
}

/// The tab of a server. An Auditor has the policy alone.
pub(crate) fn one(scene: &Scene<'_>, node: &Node, asked: &str, sent: &[Sent]) -> Html {
    let now = scene.now;
    let body = match &node.report {
        None => html! {
            (empty("No report yet", html! { p { "The policy is shown once " (node.name) " has sent its first report." } }))
            @if !sent.is_empty() { (bundles(None, sent, now)) }
        },
        Some(report) => match &report.more.rules {
            Some(rules) if report.policy_source != "none" => {
                in_force(node, report, rules, asked, sent, now)
            }
            _ => html! {
                @if report.outdated {
                    (note(Weight::Plain, "The rules are not reported", html! {
                        p { "The agent is outdated. The policy stays in force, and it is shown here once the agent is updated." }
                    }, html! { @if scene.sees && !node.cut { (go("How to update", None, &format!("/servers/{}", node.name), Look::Outlined)) } }))
                }
                (block("Details", html! {}, about(report, now)))
                @if !sent.is_empty() { (bundles(Some(report), sent, now)) }
            },
        },
    };
    html! {
        @if scene.sees { (top(scene, node, "Policy")) }
        @else { (thing(tile(Icon::Server, true), &node.name, html! {}, html! { "Policy of this server" }, html! {})) }
        @if let Some((title, what)) = node.report.as_ref().and_then(|report| trouble(&report.state)) {
            (note(Weight::Warn, &format!("{} {title}", node.name), html! { p { (what) } }, html! {}))
        }
        (body)
    }
}

/// The policies of all servers, for those who see no servers.
pub(crate) fn list(nodes: &[Node], now: u64) -> Html {
    let level_of = |report: &Report| -> String {
        let Some(rules) = &report.more.rules else {
            return "Not reported".to_owned();
        };
        let list: Vec<String> = rules
            .environments
            .iter()
            .map(|of| format!("{} ({})", level(of.set()), of.name))
            .collect();
        list.join(", ")
    };
    html! {
        (head("Policy", html! { "What each server allows, by its newest report. Horizon can only display it." }, html! {}))
        @if nodes.is_empty() {
            (empty("No servers yet", html! { p { "The policy of a server is shown here once it is connected." } }))
        } @else {
            div class="list" {
                table class="tbl plain" {
                    thead { tr { th scope="col" { "Server" } th scope="col" { "Policy level" } th scope="col" { "Version" } th scope="col" { "Reported" } } }
                    tbody {
                        @for node in nodes {
                            tr {
                                th scope="row" { a href=(format!("/servers/{}/policy", node.name)) { (node.name) } }
                                @if let Some(report) = &node.report {
                                    td { (level_of(report)) }
                                    td { (report.policy_version) small { (source(report)) } }
                                    td { (ago(node.last.unwrap_or(report.time), now)) }
                                } @else { td { "Unknown" } td { "Unknown" } td { "Never" } }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use sw_docs::v2::policy::{Click, Environment, Set};

    use super::{and, clicks};

    #[test]
    fn a_list_reads_like_a_sentence() {
        assert_eq!(and(&[]), "");
        assert_eq!(and(&["a"]), "a");
        assert_eq!(and(&["a", "b", "c"]), "a, b and c");
    }

    #[test]
    fn a_click_that_is_not_allowed_is_said() {
        let said = |of: &Environment| -> Vec<String> {
            clicks(of)
                .iter()
                .map(|rule| format!("{} {}", if rule.on { "+" } else { "-" }, rule.title))
                .collect()
        };
        let mut of = Environment::new("production", Set::Careful);
        assert_eq!(
            said(&of),
            [
                "+ Start, stop and restart",
                "- Update",
                "+ Roll back",
                "+ Back up",
                "+ Lock the server"
            ]
        );
        of.clicks = vec![Click::Start];
        assert_eq!(said(&of)[..2], ["+ Start", "- Stop and restart"]);
        let strict = said(&Environment::new("production", Set::Strict));
        assert_eq!(strict[0], "- Start, stop and restart");
        assert_eq!(strict[4], "+ Lock the server");
    }
}
