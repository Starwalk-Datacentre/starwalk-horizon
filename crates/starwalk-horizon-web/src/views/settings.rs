//! The settings (docs/ui-plan.md section 8). Only what this version has: no page of something that comes later.

use sw_store::SessionRule;
use sw_ui::page::{command, head, many};
use sw_ui::press::{Act, Look, submit};
use sw_ui::{Html, Icon, html, icon};

use crate::time::day;

/// The parts of the settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Part {
    General,
    Certificates,
    Instance,
}

impl Part {
    const ALL: [Part; 3] = [Part::General, Part::Certificates, Part::Instance];

    pub(crate) fn of(word: &str) -> Option<Part> {
        match word {
            "" => Some(Part::General),
            "certificates" => Some(Part::Certificates),
            "instance" => Some(Part::Instance),
            _ => None,
        }
    }

    pub(crate) const fn word(self) -> &'static str {
        match self {
            Part::General => "General",
            Part::Certificates => "Certificates",
            Part::Instance => "Instance",
        }
    }

    pub(crate) const fn address(self) -> &'static str {
        match self {
            Part::General => "/settings",
            Part::Certificates => "/settings/certificates",
            Part::Instance => "/settings/instance",
        }
    }

    const fn icon(self) -> Icon {
        match self {
            Part::General => Icon::Sliders,
            Part::Certificates => Icon::Shield,
            Part::Instance => Icon::Server,
        }
    }
}

/// The frame of every part.
pub(crate) fn page(here: Part, body: Html) -> Html {
    html! {
        (head("Settings", html! {}, html! {}))
        div class="with-side" {
            nav class="side-nav" aria-label="Settings" {
                @for part in Part::ALL {
                    a href=(part.address()) aria-current=[(part == here).then_some("page")] { (icon(part.icon())) (part.word()) }
                }
            }
            div { (body) }
        }
    }
}

pub(super) fn part(title: &str, what: &str, inner: Html) -> Html {
    html! {
        section class="part" {
            div { h2 { (title) } @if !what.is_empty() { p { (what) } } }
            div { (inner) }
        }
    }
}

/// `8 hours, or 15 minutes without activity`.
pub(crate) fn said(rule: SessionRule) -> String {
    let count = |n: u64, word| many(usize::try_from(n).unwrap_or(0), word);
    format!(
        "{}, or {} without activity",
        count(rule.life_hours, "hour"),
        count(rule.idle_minutes, "minute")
    )
}

/// A choice between a few numbers. One that was set otherwise is in it too.
fn number(label: &str, name: &str, list: &[u64], holds: u64, unit: &str) -> Html {
    let mut list = list.to_vec();
    if !list.contains(&holds) {
        list.push(holds);
        list.sort_unstable();
    }
    html! {
        label class="pick" {
            span { (label) }
            span class="sel" {
                select name=(name) {
                    @for one in list {
                        option value=(one) selected[one == holds] { (many(usize::try_from(one).unwrap_or(0), unit)) }
                    }
                }
                (icon(Icon::Down))
            }
        }
    }
}

#[derive(Debug)]
pub(crate) struct General {
    pub org: String,
    /// The address and the port that people use.
    pub site: String,
    pub rule: SessionRule,
    pub software_keys: bool,
    pub csrf: String,
}

pub(crate) fn general(g: &General) -> Html {
    html! {
        (part("Organization name", "Set during setup. Shown at the top left and at sign-in.", html! { p { (g.org) } }))
        (part("URL", "Set during setup. The certificates of all users are bound to it, so it cannot be changed.", html! { code { "https://" (g.site) } }))
        (part("Time zone", "For all times on these pages.", html! { p { "UTC" } }))
        (part("Session length", "Users have to sign in again after this time. A change applies to open sessions too.", html! {
            form method="post" action="/settings/session" {
                input type="hidden" name="csrf" value=(g.csrf);
                div class="picks" {
                    (number("Maximum", "life", &[1, 2, 4, 8, 12], g.rule.life_hours, "hour"))
                    (number("Without activity", "idle", &[5, 10, 15, 30], g.rule.idle_minutes, "minute"))
                }
                div class="acts" { (submit(Act::Save, Look::Main)) }
            }
        }))
        (part("Software keys", "Keys stored as a file on a computer. For testing only.", html! {
            @if g.software_keys {
                p { "Allowed. Everything approved with one is labelled. To accept security keys only, root runs this on the machine of Horizon:" }
                (command("sudo swh software-keys off"))
            } @else {
                p { "Not allowed. Only root can change that, on the machine of Horizon:" }
                (command("sudo swh software-keys on --person NAME --key 'ssh-ed25519 AAAA...'"))
            }
        }))
    }
}

#[derive(Debug)]
pub(crate) struct Certificates {
    pub users: usize,
    pub servers: usize,
    /// When the two CAs of Horizon end.
    pub access: Option<u64>,
    pub agent: Option<u64>,
    /// How many certificates are cut off, if the list can be read.
    pub revoked: Option<usize>,
}

pub(crate) fn certificates(c: &Certificates, now: u64) -> Html {
    let ends = |at: Option<u64>| match at {
        Some(at) => html! { "Expires " (day(at, now)) },
        None => html! { "Cannot be read" },
    };
    html! {
        (part("Issued by Horizon", "They authenticate connections to Horizon and nothing else.", html! {
            table class="tbl plain" {
                thead { tr { th scope="col" { "Used by" } th scope="col" { "Number" } th scope="col" { "Validity" } } }
                tbody {
                    tr { th scope="row" { "Users" } td { (c.users) } td { "365 days" small { "Renewal is offered 60 days before the end" } } }
                    tr { th scope="row" { "Servers" } td { (c.servers) } td { "90 days" small { "Renewed automatically" } } }
                    tr { th scope="row" { "Horizon" } td { "2" } td { "90 days" small { "Renewed automatically" } } }
                }
            }
        }))
        (part("Certificate authorities", "Created during setup. Their keys never leave the machine of Horizon, except in its encrypted backup.", html! {
            table class="tbl plain" {
                thead { tr { th scope="col" { "Name" } th scope="col" { "Validity" } } }
                tbody {
                    tr { th scope="row" { "Access CA" small { "For users" } } td { (ends(c.access)) } }
                    tr { th scope="row" { "Agent CA" small { "For servers" } } td { (ends(c.agent)) } }
                }
            }
        }))
        (part("Revoked certificates", "Blocked before their expiry date.", html! {
            @match c.revoked {
                Some(number) => p { (number) " of 300" },
                None => p { "The list cannot be read. On the machine of Horizon, sudo swh doctor says why." },
            }
        }))
    }
}

#[derive(Debug)]
pub(crate) struct Instance {
    pub version: &'static str,
    /// Horizon and its only server share one machine.
    pub single: bool,
    pub created: u64,
    pub now: u64,
}

pub(crate) fn instance(i: &Instance) -> Html {
    let list = |icon_of: Icon, list: &[(&str, &str)]| {
        html! {
            ul class="rules" {
                @for (title, what) in list { li { (icon(icon_of)) span { (title) small { (what) } } } }
            }
        }
    };
    html! {
        (part("Version", "Root updates it on the machine of Horizon. Apps keep running.", html! {
            p { "StarWalk Horizon " code { (i.version) } }
            (command("sudo swh upgrade"))
        }))
        (part("Installation", "", html! {
            p { @if i.single { "Horizon and your apps share one machine." } @else { "Horizon runs on its own machine." } " Set up on " (day(i.created, i.now)) "." }
        }))
        (part("Health", "Checks services, certificates, files, the clock and disk space.", command("sudo swh doctor")))
        (part("Backup of Horizon", "Users, servers, settings, activity and the keys of its CAs, in one encrypted file. No app data.", command("sudo swh backup --output horizon.backup")))
        (part("If Horizon is compromised", "What an attacker can and cannot do on your servers. The servers enforce it.", html! {
            h3 { "An attacker can" }
            (list(Icon::Warn, &[
                ("Start, stop and restart approved apps, and lock servers", "Up to 10 times in 10 minutes for each app. A locked server refuses it."),
                ("Read names, status and logs, and display false data", "What you approve is therefore shown by sw on your own computer."),
                ("Add users to Horizon", "They can approve nothing, because a server accepts only the keys in its own policy."),
            ]))
            h3 { "An attacker cannot" }
            (list(Icon::Lock, &[
                ("Run anything new, or open a shell", "Servers refuse it without an approval, signed with a key from their own policy."),
                ("Allow more on a server", "Only root does that, on the server itself."),
            ]))
        }))
    }
}
