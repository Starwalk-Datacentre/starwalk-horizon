//! The setup pages: six steps in the look of docs/ui-plan.md, and what can go wrong with each. A page has at most one
//! filled button, and it is always the next thing to do.

use sw_docs::config::Mode;
use sw_password::Broken;
use sw_ui::door::{self, Light, enter, said};
use sw_ui::page::{Sign, Weight, block, command, facts, handed, note, state};
use sw_ui::press::{Look, go};
use sw_ui::steps::{Headline, StepLink, Steps};
use sw_ui::{Html, Icon, html, icon, import_systems};

use crate::host::Firewall;

const NAMES: [&str; 6] = [
    "Organization",
    "Admin account",
    "Address",
    "Apps",
    "Access package",
    "Test sign-in",
];

const FOOT: &str =
    "This page is not on the network. Only this machine and your SSH tunnel reach it.";

/// Where the setup pages are, for their forms and links.
#[derive(Clone, Debug)]
pub(crate) struct Frame {
    /// `/setup/<token>`.
    pub base: String,
}

impl StepLink for Frame {
    fn of(&self, step: usize) -> String {
        format!("{}/{step}", self.base)
    }
}

/// From step 5 on, an answer that changes voids the package. So the way to an answer leads over the page that says so.
#[derive(Debug)]
struct ByWarning<'a>(&'a Frame);

impl StepLink for ByWarning<'_> {
    fn of(&self, step: usize) -> String {
        if step < 5 {
            self.0.back()
        } else {
            self.0.of(step)
        }
    }
}

impl Frame {
    fn back(&self) -> String {
        format!("{}/back", self.base)
    }
}

fn draw(
    current: usize,
    to: Option<&dyn StepLink>,
    again: Option<u32>,
    title: &str,
    sub: Html,
    body: Html,
) -> Html {
    let headline = if current == 1 || current > NAMES.len() {
        Headline::Large
    } else {
        Headline::Plain
    };
    Steps {
        names: &NAMES,
        current,
        to,
        again,
        foot: FOOT,
    }
    .draw(title, headline, sub, body)
}

/// Something that is typed.
#[derive(Default)]
struct Typed<'a> {
    label: &'a str,
    name: &'a str,
    holds: &'a str,
    hint: &'a str,
    wrong: &'a str,
    secret: bool,
    autocomplete: &'a str,
    needed: bool,
    first: bool,
}

fn typed(t: &Typed<'_>) -> Html {
    html! {
        label class="field" {
            span { (t.label) }
            input type=(if t.secret { "password" } else { "text" }) name=(t.name) value=[(!t.secret).then_some(t.holds)]
                autocomplete=(if t.autocomplete.is_empty() { "off" } else { t.autocomplete })
                autocapitalize="none" spellcheck="false" required[t.needed] autofocus[t.first]
                aria-invalid=[(!t.wrong.is_empty()).then_some("true")];
            @if !t.wrong.is_empty() { span class="err" role="alert" { (t.wrong) } }
            @else if !t.hint.is_empty() { small { (t.hint) } }
        }
    }
}

fn back(to: &str) -> Html {
    go("Back", None, to, Look::Plain)
}

/// What was found: its name, how it is, what that means, and the command that mends it.
fn found(name: &str, sign: Sign, word: &str, what: &str, fix: Option<&str>) -> Html {
    html! {
        li {
            b { (name) }
            div {
                (state(sign, word))
                @if !what.is_empty() { small { (what) } }
                @if let Some(fix) = fix { (command(fix)) }
            }
        }
    }
}

pub(crate) fn organization(frame: &Frame, org: &str, error: &str) -> Html {
    let need = |which: Icon, title: &str, text: &str| {
        html! { li { (icon(which)) div { (title) small { (text) } } } }
    };
    draw(
        1,
        Some(frame),
        None,
        "Set up Horizon",
        html! { "Six short steps. The last one is a test sign-in." },
        html! {
            form method="post" action=(frame.of(1)) {
                (typed(&Typed { label: "Organization name", name: "org", holds: org, wrong: error, hint: "Shown at the top left and at sign-in.", needed: true, first: true, ..Typed::default() }))
                div class="acts low" { (enter("Continue")) }
            }
            (block("What you need", html! {}, html! {
                ul class="rules" {
                    (need(Icon::Globe, "This browser", "It will hold your certificate."))
                    (need(Icon::Key, "A security key", "FIDO2, such as a YubiKey 5. It approves a deploy with a touch. You can finish setup without one."))
                    (need(Icon::Term, "A terminal on your own computer", "For sw, the program that signs. You install it after setup."))
                }
                p class="under" { "Setup runs until you finish it. If you have to leave, stop this machine and run the installer again later." }
            }))
        },
    )
}

/// What is wrong with the login that was typed.
#[derive(Clone, Debug, Default)]
pub(crate) struct LoginErrors {
    pub name: String,
    pub broken: Vec<Broken>,
    pub mismatch: bool,
}

/// The first rule that a password breaks, in words.
fn password_error(broken: &[Broken]) -> String {
    match broken.first() {
        Some(Broken::Short(n)) => format!("Use at least 12 characters. This one has {n}."),
        Some(Broken::Long) => "Use 128 characters or fewer.".to_owned(),
        Some(Broken::Common) => {
            "This password is one of the 10,000 most common ones. Choose another.".to_owned()
        }
        Some(Broken::Username) => "The password cannot be your username.".to_owned(),
        None => String::new(),
    }
}

pub(crate) fn login(frame: &Frame, name: &str, held: bool, errors: &LoginErrors) -> Html {
    let password = password_error(&errors.broken);
    let mismatch = if errors.mismatch {
        "The two passwords are not the same."
    } else {
        ""
    };
    draw(
        2,
        Some(frame),
        None,
        "Admin account",
        html! { "You sign in with a certificate and this password. One of them alone opens nothing." },
        html! {
            form method="post" action=(frame.of(2)) {
                (typed(&Typed { label: "Username", name: "name", holds: name, wrong: &errors.name, hint: "Also the name on your certificate. Lowercase letters, digits and hyphens.", autocomplete: "username", needed: true, first: true, ..Typed::default() }))
                (typed(&Typed { label: "Password", name: "password", wrong: &password, hint: if held { "Leave both empty to keep the password you set." } else { "At least 12 characters." }, secret: true, autocomplete: "new-password", needed: !held, ..Typed::default() }))
                (typed(&Typed { label: "Repeat password", name: "confirm", wrong: mismatch, secret: true, autocomplete: "new-password", needed: !held, ..Typed::default() }))
                div class="acts low" { (enter("Continue")) (back(&frame.of(1))) }
            }
        },
    )
}

/// What the checks of step 3 found.
#[derive(Clone, Debug)]
pub(crate) struct Checks {
    pub clock: bool,
    /// Bytes free where Horizon keeps its files, if they could be asked.
    pub free: Option<u64>,
    pub lacks: Vec<String>,
    pub firewall: Option<Firewall>,
}

/// The values and errors of step 3.
#[derive(Clone, Debug, Default)]
pub(crate) struct Reach {
    pub address: String,
    pub people_port: String,
    pub agent_port: String,
    pub address_error: String,
    pub people_error: String,
    pub agent_error: String,
}

const GIGABYTE: u64 = 1024 * 1024 * 1024;

fn firewall_rules(firewall: Firewall, people: &str, agent: &str) -> Vec<String> {
    match firewall {
        Firewall::Ufw => vec![
            format!("sudo ufw allow {people}/tcp"),
            format!("sudo ufw allow {agent}/tcp"),
        ],
        Firewall::Firewalld => vec![
            format!("sudo firewall-cmd --permanent --add-port={people}/tcp --add-port={agent}/tcp"),
            "sudo firewall-cmd --reload".to_owned(),
        ],
    }
}

fn enough_disk(checks: &Checks) -> bool {
    checks.free.is_none_or(|free| free >= GIGABYTE)
}

/// Whether the checks let step 3 go on: the clock and the disk. The container tools only change step 4.
pub(crate) fn passes(checks: &Checks) -> bool {
    checks.clock && enough_disk(checks)
}

fn checked(reach: &Reach, checks: &Checks) -> Html {
    html! {
        ul class="found" {
            @if reach.people_error.is_empty() && reach.agent_error.is_empty() { (found("Ports", Sign::Good, "Free", "", None)) }
            @else { (found("Ports", Sign::Bad, "Choose another port", "", None)) }
            @if checks.clock { (found("Clock", Sign::Good, "In sync", "", None)) }
            @else { (found("Clock", Sign::Bad, "Not in sync", "Certificates hold from one moment to another, so the time has to be right.", Some("sudo timedatectl set-ntp true"))) }
            @match checks.free {
                None => (found("Disk", Sign::Unknown, "Could not be checked", "", None)),
                Some(free) if free >= GIGABYTE => (found("Disk", Sign::Good, &format!("{} GB free", free / GIGABYTE), "", None)),
                Some(_) => (found("Disk", Sign::Bad, "Less than 1 GB free", "Make room, then check again.", None)),
            }
            @if checks.lacks.is_empty() { (found("Podman", Sign::Good, "Ready", "", None)) }
            @else { (found("Podman", Sign::Warn, "Incomplete", "This matters only if your apps run on this machine. The next step says what is missing.", None)) }
        }
    }
}

pub(crate) fn address(frame: &Frame, reach: &Reach, checks: &Checks) -> Html {
    draw(
        3,
        Some(frame),
        None,
        "Address",
        html! { "Your certificates are made for this address. It cannot be changed after setup." },
        html! {
            form method="post" action=(frame.of(3)) {
                (typed(&Typed { label: "IP address or domain name", name: "address", holds: &reach.address, wrong: &reach.address_error, hint: "What you will open in your browser. On a cloud server the suggested address can be a private one, so check it.", needed: true, ..Typed::default() }))
                div class="pair-in" {
                    (typed(&Typed { label: "Port for users", name: "people_port", holds: &reach.people_port, wrong: &reach.people_error, hint: "Browsers connect here.", needed: true, ..Typed::default() }))
                    (typed(&Typed { label: "Port for servers", name: "agent_port", holds: &reach.agent_port, wrong: &reach.agent_error, hint: "Your servers connect here. Horizon never connects to them.", needed: true, ..Typed::default() }))
                }
                (block("Checks", html! {}, checked(reach, checks)))
                @if let Some(firewall) = checks.firewall {
                    div class="gap-up" { (note(Weight::Warn, "A firewall is active", html! {
                        p { "The installer did not change it. Open both ports before the test sign-in:" }
                        @for rule in firewall_rules(firewall, &reach.people_port, &reach.agent_port) { (command(&rule)) }
                    }, html! {})) }
                }
                // The first button of a form is the one that Enter presses.
                div class="acts low" {
                    button type="submit" class="btn main" name="do" value="continue" disabled[!passes(checks)] { "Continue" }
                    button type="submit" class="btn" name="do" value="check" formnovalidate { "Check again" }
                    (back(&frame.of(2)))
                }
            }
        },
    )
}

/// The values and errors of step 4.
#[derive(Clone, Debug)]
pub(crate) struct Apps {
    pub mode: Mode,
    pub node: String,
    pub key: String,
    pub node_error: String,
    pub key_error: String,
    pub lacks: Vec<String>,
    pub install_command: &'static str,
    /// Why step 5 could not run.
    pub failed: String,
}

pub(crate) fn apps(frame: &Frame, apps: &Apps) -> Html {
    let lacking = !apps.lacks.is_empty();
    let single = apps.mode == Mode::Single && !lacking;
    let option = |value: &str, chosen: bool, off: bool, word: &str, what: &str| {
        html! {
            label class=[off.then_some("off")] {
                input type="radio" name="mode" value=(value) checked[chosen] disabled[off];
                span { (word) small { (what) } }
            }
        }
    };
    draw(
        4,
        Some(frame),
        None,
        "Apps",
        html! { "Choose where your apps run. You can add more servers later." },
        html! {
            @if !apps.failed.is_empty() { (note(Weight::Bad, "The access package was not made", html! { p { (apps.failed) } }, html! {})) }
            form method="post" action=(frame.of(4)) class="where" {
                fieldset class="opts" {
                    legend { "Server" }
                    (option("single", single, lacking, "This machine", "For trying it out and for small setups. Horizon and your apps share it, as different system users."))
                    (option("separate", !single, false, "Another server", "For production. This machine runs only Horizon. You add the server after setup, with one command."))
                }
                @if lacking {
                    (note(Weight::Warn, "This machine cannot run apps yet", html! {
                        p { "The installer adds no system packages. To use this machine, install what is missing as root and check again." }
                        ul class="lacks" { @for line in &apps.lacks { li { (line) } } }
                        (command(apps.install_command))
                    }, go("Check again", None, &frame.of(4), Look::Outlined)))
                } @else {
                    // The stylesheet shows these for "This machine" only.
                    div class="here" {
                        (typed(&Typed { label: "Server name", name: "node", holds: &apps.node, wrong: &apps.node_error, hint: "What this machine is called in Horizon. Lowercase letters, digits and hyphens.", ..Typed::default() }))
                        (typed(&Typed { label: "Public key of your security key, optional", name: "key", holds: &apps.key, wrong: &apps.key_error, hint: "The line in its .pub file. It lets you approve deploys. Root on this machine can add it later.", ..Typed::default() }))
                        (note(Weight::Plain, "Single machine mode", html! {
                            p { "If somebody takes over Horizon, only this machine's operating system stands between them and your apps. On another server they could only start, stop, restart, update and undo what you allowed there. Horizon shows this mode on every page." }
                        }, html! {}))
                    }
                }
                div class="acts low" { (enter("Continue")) (back(&frame.of(3))) }
            }
        },
    )
}

/// The units that going live starts, and whether each is up.
pub(crate) type Units = [(&'static str, bool); 3];

fn units(units: &Units, waiting: bool) -> Html {
    html! {
        ul class="found wide" {
            @for (unit, up) in units {
                @let (sign, word) = match (*up, waiting) {
                    (true, _) => (Sign::Good, "Running"),
                    (false, true) => (Sign::Busy, "Starting"),
                    (false, false) => (Sign::Bad, "Not running"),
                };
                li { code { (unit) } div { (state(sign, word)) } }
            }
        }
    }
}

pub(crate) fn going_live(found: &Units) -> Html {
    draw(
        5,
        None,
        Some(1),
        "Horizon is starting",
        html! { "Your certificates are made. The access package follows on this page." },
        units(found, true),
    )
}

pub(crate) fn did_not_start(frame: &Frame, found: &Units) -> Html {
    draw(
        5,
        Some(&ByWarning(frame)),
        None,
        "Horizon did not start",
        html! { "Setup goes on once it runs." },
        html! {
            (units(found, false))
            div class="gap-up" { (note(Weight::Bad, "Find the cause", html! {
                p { "Run this as root on this machine. It checks the units, ports and files, and says what to fix." }
                (command("sudo swh doctor"))
            }, html! {})) }
            div class="acts low" { (go("Check again", None, &frame.of(5), Look::Main)) (back(&frame.back())) }
        },
    )
}

/// The package page of step 5.
#[derive(Debug)]
pub(crate) struct Package<'a> {
    pub name: &'a str,
    pub org: &'a str,
    pub serial: &'a str,
    pub passphrase: &'a str,
}

const IMPORTED: &str = "I have imported it";

pub(crate) fn package(frame: &Frame, p: &Package<'_>) -> Html {
    let download = format!("{}/package", frame.base);
    draw(
        5,
        // No links: whoever leaves this page does not see the passphrase again.
        None,
        None,
        "Access package",
        html! { "Shown only once. Download the file and write down the passphrase before you go on." },
        html! {
            (handed(&[
                ("Certificate file", html! { code { "starwalk-access-" (p.name) ".p12" } }, Some(go("Download", Some(Icon::Download), &download, Look::Main))),
                ("Passphrase", html! { code class="secret" { (p.passphrase) } }, None),
            ]))
            p class="under" { "The file holds your certificate, its private key, and the root that lets your browser trust Horizon. This machine keeps the key in memory only and forgets it with the download. If the download fails, go back and make a new package." }
            (block("Import the file", html! {}, import_systems()))
            (block("Your certificate", html! {}, facts(&[
                ("User", html! { (p.name) ", Admin" }),
                ("Issuer", html! { (p.org) " access CA" }),
                ("Valid for", html! { "365 days. Horizon offers a new one 60 days before the end." }),
                ("Serial", html! { code { (p.serial) } }),
            ])))
            div class="acts low" { (go(IMPORTED, None, &frame.of(6), Look::Outlined)) (back(&frame.back())) }
        },
    )
}

pub(crate) fn offered_once(frame: &Frame) -> Html {
    draw(
        5,
        Some(&ByWarning(frame)),
        None,
        "Access package",
        html! { "The file and its passphrase were shown once. This machine keeps neither." },
        html! {
            (note(Weight::Warn, "Not saved?", html! {
                p { "Go back, change an answer or enter your password again, and continue. That makes a new package, and the old one stops working." }
            }, html! {}))
            div class="acts low" { (go(IMPORTED, None, &frame.of(6), Look::Main)) (back(&frame.back())) }
        },
    )
}

pub(crate) fn going_back(frame: &Frame) -> Html {
    let effect = |which: Icon, title: &str, text: &str| {
        html! { li { (icon(which)) div { (title) small { (text) } } } }
    };
    draw(
        5,
        None,
        None,
        "Go back and change an answer?",
        html! { "Nothing happens until you change one. Then:" },
        html! {
            ul class="rules" {
                (effect(Icon::Ban, "The access package you have stops working", "Delete it from your browser."))
                (effect(Icon::File, "You get a new package", "With a new key and a new passphrase, shown once."))
                (effect(Icon::Restart, "Horizon restarts with the new answers", "This works until you finish setup."))
            }
            div class="acts low" { (go("Go back", None, &frame.of(4), Look::Main)) (go("Stay here", None, &frame.of(5), Look::Outlined)) }
        },
    )
}

fn finish(frame: &Frame, look: Look, sub: &str) -> Html {
    html! {
        (block("Finish setup", html! {}, html! {
            p class="under" { "Setup closes for good. Horizon keeps running and answers only to certificates. " (sub) }
            form method="post" action=(frame.of(6)) {
                div class="acts low" {
                    button type="submit" class=(if look == Look::Main { "btn main" } else { "btn" }) { "Finish setup" }
                    (back(&frame.of(5)))
                }
            }
        }))
    }
}

pub(crate) fn test_it(frame: &Frame, site: &str, name: &str, looked: &str) -> Html {
    let url = format!("https://{site}");
    draw(
        6,
        Some(&ByWarning(frame)),
        Some(3),
        "Test sign-in",
        html! { "Sign in once at the real address, to see that your certificate works." },
        html! {
            section class="note" {
                div {
                    (state(Sign::Busy, "Waiting for your first sign-in"))
                    p { "This page looks every 3 seconds, last at " (looked) " UTC." }
                }
                div class="acts" { a class="btn main" href=(url) target="_blank" rel="noopener noreferrer" { (icon(Icon::Open)) "Open Horizon" } }
            }
            ol class="how" {
                li { "Open " code { (url) } " in the browser that holds your certificate." }
                li { "Choose the certificate " b { (name) } " when the browser asks." }
                li { "Sign in with your password." }
            }
            (block("If it does not work", html! {}, facts(&[
                ("The page does not load", html! { "Open both ports in the firewall of this machine and in the panel of your provider." }),
                ("No certificate is offered", html! { "Import the file again, then restart the browser." }),
                ("The browser warns", html! { "Import the root from the file as a trusted authority, and compare the address with the one of step 3." }),
            ])))
            (finish(frame, Look::Outlined, "If you have not signed in by then and it does not work, only root on this machine can make you a new package."))
        },
    )
}

pub(crate) fn signed_in(frame: &Frame, name: &str, when: &str, serial: &str) -> Html {
    draw(
        6,
        Some(&ByWarning(frame)),
        None,
        "Test sign-in",
        html! { "Your certificate and your password work at the real address." },
        html! {
            (facts(&[
                ("Status", state(Sign::Good, &format!("{name} signed in"))),
                ("When", html! { (when) " UTC" }),
                ("Certificate", html! { code { (serial) } }),
            ]))
            (finish(frame, Look::Main, ""))
        },
    )
}

/// The last page: setup is closed.
pub(crate) fn finished(site: &str, name: &str) -> Html {
    let url = format!("https://{site}");
    draw(
        NAMES.len() + 1,
        None,
        None,
        "Horizon is ready",
        html! { "Setup is finished and closed. You can close the SSH tunnel." },
        html! {
            (facts(&[
                ("Address", html! { code { (url) } }),
                ("Certificate", html! { "Choose " b { (name) } " when the browser asks." }),
            ]))
            div class="acts low" { (go("Open Horizon", Some(Icon::Open), &url, Look::Main)) }
        },
    )
}

pub(crate) fn enter_code(error: &str) -> Html {
    door::before(
        "Setup code",
        Light::None,
        html! {
            p { "It is part of the link that the installer printed. Open that link, or type the code here." }
            form method="get" action="/setup" {
                (typed(&Typed { label: "Code", name: "code", wrong: error, needed: true, first: true, ..Typed::default() }))
                div { (enter("Continue")) }
            }
        },
    )
}

/// A page with a message and no way on from here.
pub(crate) fn stop(title: &str, text: &str, fix: Option<&str>) -> Html {
    door::before(
        title,
        Light::None,
        html! {
            (said(false, text))
            @if let Some(fix) = fix { (command(fix)) }
        },
    )
}
