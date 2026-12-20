//! The setup pages, after the approved boards (setup 1 to 6 and their failure states).

use sw_docs::config::Mode;
use sw_password::Broken;
use sw_ui::{
    Button, Door, Field, Html, Icon, Tone, access_pass, banner, cmd, dot_pill, field, html, icon,
    icon_lg, import_systems, link, note_card, pill, secret, setup_page, submit,
};

use crate::host::Firewall;

/// Where the setup pages are, for their forms and links.
#[derive(Clone, Debug)]
pub(crate) struct Frame {
    /// The port of this program.
    pub port: u16,
    /// `/setup/<token>`.
    pub base: String,
}

impl Frame {
    fn step(&self, step: usize) -> String {
        format!("{}/{step}", self.base)
    }
}

const FOOT: &str =
    "Nothing on this page is reachable from the network. Setup closes for good when you finish it.";

fn chips(port: u16) -> [String; 2] {
    [
        format!("localhost:{port}"),
        "through your SSH tunnel".to_owned(),
    ]
}

fn door(port: u16, refresh: Option<u32>, body: Html) -> Html {
    let chips = chips(port);
    let chips = [chips[0].as_str(), chips[1].as_str()];
    sw_ui::door(
        &Door {
            title: "Setup · StarWalk Horizon",
            label: "Setup",
            chips: &chips,
            foot: FOOT,
            refresh,
        },
        body,
    )
}

fn step(frame: &Frame, current: usize, refresh: Option<u32>, main: Html, aside: Html) -> Html {
    let chips = chips(frame.port);
    let chips = [chips[0].as_str(), chips[1].as_str()];
    setup_page(
        &Door {
            title: "Setup · StarWalk Horizon",
            label: "Setup",
            chips: &chips,
            foot: FOOT,
            refresh,
        },
        current,
        main,
        aside,
    )
}

fn panel(title: &str, sub: &str, body: Html) -> Html {
    html! {
        section class="panel" {
            div { h1 { (title) } @if !sub.is_empty() { p class="mut" { (sub) } } }
            (body)
        }
    }
}

/// The foot of a step: back, and on.
fn onward(back: Option<&str>, next: Html) -> Html {
    html! {
        div class="spread foot-rule" {
            @if let Some(back) = back { (link("Back", back, Button::Ghost)) }
            span class="to-right actions" { (next) }
        }
    }
}

fn row(ok: bool, title: &str, text: &str, fix: Option<&str>) -> Html {
    html! {
        div class="check" {
            @if ok { span class="green" { (icon(Icon::Check)) } } @else { span class="red" { (icon(Icon::Cross)) } }
            div class="grow stack-sm" {
                div { b { (title) " " } span class="what" { (text) } }
                @if let Some(fix) = fix { div { (cmd(fix)) } }
            }
        }
    }
}

fn need(which: Icon, title: &str, text: &str, tag: Html) -> Html {
    html! {
        div class="check" {
            span class="tile" { (icon(which)) }
            div class="grow" { b { (title) } div class="what" { (text) } }
            (tag)
        }
    }
}

pub(crate) fn organisation(frame: &Frame, org: &str, error: &str) -> Html {
    let main = panel(
        "Name your organisation",
        "The first of five short steps, then one test sign in. It takes about three minutes.",
        html! {
            form method="post" action=(frame.step(1)) class="stack" {
                (field(&Field { name: "org", label: "Organisation name", value: org, error, hint: "Shown at the top of every page.", autofocus: true, ..Field::default() }))
                div class="checks" {
                    div class="checks-head" { "What you will need" }
                    (need(Icon::Check, "This browser", "You are already using it.", pill("Ready", Tone::Ok)))
                    (need(Icon::Key, "A security key", "A FIDO2 key, such as a YubiKey 5. It approves every deploy with a touch. Setup works without one, but you cannot deploy until you have one.", pill("Needed to deploy", Tone::Warn)))
                    (need(Icon::Term, "A terminal on your own computer", "For the sw tool that signs. You install it after setup.", pill("After setup", Tone::Mute)))
                }
                (onward(None, submit("Continue", Button::Primary)))
            }
        },
    );
    let aside = note_card(
        "This page",
        Icon::Lock,
        &[
            (
                "Only on this machine",
                "You reached it through your SSH tunnel. It is not on the network, so nobody else can see it.",
            ),
            (
                "You finish it",
                "Setup runs until you press Finish. If you have to leave, stop the machine and run the installer again later.",
            ),
        ],
    );
    step(frame, 1, None, main, aside)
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
            "That password is on the list of the 10,000 most common ones.".to_owned()
        }
        Some(Broken::Username) => "The password cannot be your username.".to_owned(),
        None => String::new(),
    }
}

fn layer(number: u32, title: &str, text: &str, now: bool) -> Html {
    html! {
        ol class="rail" { li class=(if now { "now" } else { "" }) { span class="mark" { (number) } div { b { (title) } small { (text) } } } }
    }
}

pub(crate) fn login(frame: &Frame, name: &str, held: bool, errors: &LoginErrors) -> Html {
    let password = password_error(&errors.broken);
    let mismatch = if errors.mismatch {
        "The two passwords are not the same."
    } else {
        ""
    };
    let main = panel(
        "Create your login",
        "This is the second layer. To get in, someone needs your certificate and this login.",
        html! {
            form method="post" action=(frame.step(2)) class="stack" {
                (field(&Field { name: "name", label: "Username", value: name, error: &errors.name, hint: "Also the name on your certificate, so choose one you will recognise. Lowercase letters, digits and hyphens.", mono: true, autocomplete: "username", autofocus: true, ..Field::default() }))
                (field(&Field { name: "password", label: "Password", kind: "password", error: &password, autocomplete: "new-password", hint: if held { "Leave both empty to keep the password you set." } else { "" }, ..Field::default() }))
                (field(&Field { name: "confirm", label: "Confirm password", kind: "password", error: mismatch, autocomplete: "new-password", ..Field::default() }))
                p class="small" { "12 to 128 characters. Not one of the 10,000 most common passwords. Not your username." }
                (onward(Some(&frame.step(1)), submit("Continue", Button::Primary)))
            }
        },
    );
    let aside = html! {
        div class="note-card" {
            div class="note-title" { "Two layers" }
            (layer(1, "Your certificate", "It belongs to your device. Without it the connection is refused and nothing is shown.", true))
            (layer(2, "This login", "It proves it is you. Stored as an argon2id hash, with a limit on tries.", false))
            p { "One alone opens nothing." }
        }
    };
    step(frame, 2, None, main, aside)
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

fn gigabytes(bytes: u64) -> u64 {
    bytes / (1024 * 1024 * 1024)
}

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

/// Whether the checks let step 3 go on: the clock and the disk. The container tools only change step 4.
pub(crate) fn passes(checks: &Checks) -> bool {
    checks.clock && checks.free.is_none_or(|free| free >= 1024 * 1024 * 1024)
}

pub(crate) fn address(frame: &Frame, reach: &Reach, checks: &Checks) -> Html {
    let free = |error: &str| {
        if error.is_empty() {
            "Free when checked."
        } else {
            ""
        }
    };
    let disk_ok = checks.free.is_none_or(|bytes| bytes >= 1024 * 1024 * 1024);
    let disk = checks.free.map_or_else(
        || "could not be checked".to_owned(),
        |bytes| {
            if disk_ok {
                format!("{} GB free", gigabytes(bytes))
            } else {
                "less than 1 GB free".to_owned()
            }
        },
    );
    let containers = if checks.lacks.is_empty() {
        "rootless Podman and what it needs are there".to_owned()
    } else {
        "some of what apps need is missing. It only changes the choice in step 4.".to_owned()
    };
    let main = panel(
        "How will you reach Horizon?",
        "The certificate is made for this address. Use the one you will type in your browser.",
        html! {
            form method="post" action=(frame.step(3)) class="stack" {
                (field(&Field { name: "address", label: "Address of Horizon", value: &reach.address, error: &reach.address_error, hint: "Prefilled with the address this machine uses. On a cloud server it may be a private one, so check it.", mono: true, ..Field::default() }))
                div class="row" {
                    div class="grow-1" { (field(&Field { name: "people_port", label: "Port for people", value: &reach.people_port, error: &reach.people_error, hint: free(&reach.people_error), mono: true, ..Field::default() })) }
                    div class="grow-1" { (field(&Field { name: "agent_port", label: "Port for servers", value: &reach.agent_port, error: &reach.agent_error, hint: free(&reach.agent_error), mono: true, ..Field::default() })) }
                }
                div class="checks" {
                    div class="checks-head" { "Checked on this machine" }
                    (row(checks.clock, "Clock", if checks.clock { "in sync, so certificates will not fail on time" } else { "is not in sync, so certificates could fail on time." }, (!checks.clock).then_some("sudo timedatectl set-ntp true")))
                    (row(disk_ok, "Disk", &disk, None))
                    (row(checks.lacks.is_empty(), "Containers", &containers, None))
                }
                @if let Some(firewall) = checks.firewall {
                    div class="banner banner-warn" {
                        (icon(Icon::Warn))
                        div class="stack-sm" {
                            div { b { "A firewall is active" } span { "The installer changed nothing. Allow both ports before the test in the last step:" } }
                            @for rule in firewall_rules(firewall, &reach.people_port, &reach.agent_port) { div { (cmd(&rule)) } }
                        }
                    }
                }
                (onward(Some(&frame.step(2)), html! {
                    button type="submit" class="btn" name="do" value="check" { "Check again" }
                    button type="submit" class="btn btn-pri" name="do" value="continue" disabled[!passes(checks)] { "Continue" }
                }))
            }
        },
    );
    let aside = html! {
        (note_card("Why an address", Icon::Globe, &[
            ("A certificate names its place", "Browsers refuse a certificate for a different address, so it has to be right."),
            ("Fixed once setup is done", "Your access package and the root your browser trusts are made for this address. A new address would mean new packages for everyone. A domain name you will keep is a better choice than a bare IP address."),
        ]))
        (note_card("Two ports", Icon::Net, &[
            ("People", "Browsers connect here, with a certificate."),
            ("Servers", "Your servers connect out to this port. Horizon never connects to them."),
        ]))
    };
    step(frame, 3, None, main, aside)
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

fn option(
    value: &str,
    checked: bool,
    off: bool,
    title: &str,
    tag: &str,
    points: [&str; 3],
) -> Html {
    html! {
        label class=(if off { "option option-off" } else { "option" }) {
            span class="spread" {
                input type="radio" name="mode" value=(value) checked[checked] disabled[off];
                span { b { (title) } div class="small mono" { (tag) } }
            }
            ul { @for point in points { li { (icon(Icon::Check)) (point) } } }
        }
    }
}

pub(crate) fn apps(frame: &Frame, apps: &Apps) -> Html {
    let this_off = !apps.lacks.is_empty();
    let single = apps.mode == Mode::Single && !this_off;
    let main = panel(
        "Where will your apps run?",
        "You can add more servers later, whichever you pick.",
        html! {
            @if !apps.failed.is_empty() { (banner(Tone::Bad, "The package was not made", &apps.failed)) }
            form method="post" action=(frame.step(4)) class="stack" {
                div class="row row-stretch" {
                    (option("single", single, this_off, "This machine", "Try it out, small setups", [
                        "Horizon and your apps share this server.",
                        "They run as different system users, and the policy file belongs to root.",
                        "Add other servers whenever you like.",
                    ]))
                    (option("separate", !single, false, "Another server", "For production", [
                        "This machine only runs Horizon.",
                        "You run one command on your own computer to add the server.",
                        "The full security claim is made for this setup.",
                    ]))
                }
                @if this_off {
                    (banner(Tone::Warn, "The installer adds no system packages", "To run apps on this machine, install what is missing as root, then come back to this step:"))
                    ul class="small" { @for line in &apps.lacks { li { (line) } } }
                    div { (cmd(apps.install_command)) }
                } @else {
                    (field(&Field { name: "node", label: "Name of this machine as a server", value: &apps.node, error: &apps.node_error, hint: "Lowercase letters, digits and hyphens.", mono: true, ..Field::default() }))
                    (field(&Field { name: "key", label: "Your signing key (optional now)", value: &apps.key, error: &apps.key_error, hint: "The public part of your security key, from its .pub file. This machine writes it into its own policy file, which only root can change. No key yet? Skip this and add it later, as root on this machine.", mono: true, ..Field::default() }))
                    (banner(Tone::Info, "Single machine mode, said plainly", "If Horizon were taken over, an attacker would still have to break out through this machine's operating system to reach your apps. On another server they would get nothing there. Horizon shows this note on every page."))
                }
                (onward(Some(&frame.step(3)), submit("Continue", Button::Primary)))
            }
        },
    );
    let aside = note_card(
        "Which one?",
        Icon::Server,
        &[
            (
                "This machine",
                "The quickest way to see it work. Good for trying it out and for small setups.",
            ),
            (
                "Another server",
                "What we suggest once you rely on it. Horizon then holds nothing that could reach your apps.",
            ),
        ],
    );
    step(frame, 4, None, main, aside)
}

/// The units that going live starts, and whether each is up.
pub(crate) type Units = [(&'static str, bool); 3];

fn units(units: &Units, waiting: bool) -> Html {
    html! {
        @for (unit, up) in units {
            div class="check" {
                @if *up { span class="green" { (icon(Icon::Check)) } }
                @else if waiting { span class="spinner" aria-label="starting" {} }
                @else { span class="red" { (icon(Icon::Cross)) } }
                span class="grow mono" { (unit) }
                @if *up { (dot_pill("Started", Tone::Ok)) }
                @else if waiting { (dot_pill("Starting", Tone::Mute)) }
                @else { (dot_pill("Failed", Tone::Bad)) }
            }
        }
    }
}

pub(crate) fn going_live(frame: &Frame, found: &Units) -> Html {
    let main = panel(
        "Making your access package",
        "Horizon is being made ready on its real address. This takes a few seconds. Keep this page open.",
        html! {
            div class="checks" {
                div class="checks-head" { "What is happening" }
                (row(true, "Certificates made", "for both CAs, the two listeners and your package.", None))
                (row(true, "Files written", "for the units that run Horizon.", None))
                (units(found, true))
            }
        },
    );
    step(frame, 5, Some(1), main, html! {})
}

pub(crate) fn did_not_start(frame: &Frame, found: &Units) -> Html {
    let main = panel(
        "Horizon did not start",
        "Setup cannot go on until it does.",
        html! {
            div class="checks" { div class="checks-head" { "What happened" } (units(found, false)) }
            (banner(Tone::Bad, "A unit failed", "As root on this machine, run swh doctor. It checks the units, ports and files, and says what to fix."))
            div { (cmd("sudo swh doctor")) }
            (onward(Some(&format!("{}/back", frame.base)), link("Check again", &frame.step(5), Button::Second)))
        },
    );
    step(frame, 5, None, main, html! {})
}

/// The package page of step 5.
#[derive(Debug)]
pub(crate) struct Package<'a> {
    pub name: &'a str,
    pub org: &'a str,
    pub serial: &'a str,
    pub size: usize,
    pub passphrase: &'a str,
}

fn what_is_in_it() -> Html {
    html! {
        (note_card("What is in the file", Icon::File, &[
            ("Your certificate", "Public. It names you and your device."),
            ("Its private key", "Made on this server, kept in memory and wiped once you have downloaded it. If the download fails, go back and make a new one."),
            ("The access CA root", "Public. It lets your browser trust Horizon."),
        ]))
        (note_card("Keep the passphrase", Icon::Lock, &[("", "Without it the file cannot be opened. It is shown once and never stored.")]))
    }
}

pub(crate) fn package(frame: &Frame, p: &Package<'_>) -> Html {
    let file = format!("starwalk-access-{}.p12", p.name);
    let size = format!(
        "{}.{} KB · certificate, key, access CA root",
        p.size / 1024,
        (p.size % 1024) * 10 / 1024
    );
    let detail = format!("{} · Admin", p.org);
    let short = match (
        p.serial.get(..4),
        p.serial.get(p.serial.len().saturating_sub(4)..),
    ) {
        (Some(first), Some(last)) => format!("{first}…{last}"),
        _ => p.serial.to_owned(),
    };
    let issuer = format!("{} access CA", p.org);
    let download = format!("{}/package", frame.base);
    let main = panel(
        "Get your access package",
        "A certificate, its key and the root that lets your browser trust Horizon, in one file.",
        html! {
            (access_pass(p.name, &detail, &[("VALID FOR", "365 days"), ("SERIAL", &short), ("ISSUER", &issuer)], html! {
                div class="spread" { (icon(Icon::File)) div class="grow-1" { div class="mono wrap" { (file) } div class="small" { (size) } } }
                a class="btn btn-pri btn-wide" href=(download) { (icon(Icon::Download)) "Download package" }
                (secret("Passphrase, shown once", p.passphrase, ""))
            }))
            div { h2 { "Import it" } }
            (import_systems())
            p class="small" { "The test comes next." }
            (onward(Some(&format!("{}/back", frame.base)), link("I have imported it", &frame.step(6), Button::Primary)))
        },
    );
    step(frame, 5, None, main, what_is_in_it())
}

pub(crate) fn offered_once(frame: &Frame) -> Html {
    let main = panel(
        "The package was offered once",
        "It is not kept on this machine, and its passphrase is not stored.",
        html! {
            (banner(Tone::Warn, "If you did not save it, make a new one", "Go back, change an answer or enter your password again, and go on: that makes a new package, and voids the one you did not save."))
            (onward(Some(&format!("{}/back", frame.base)), link("I have imported it", &frame.step(6), Button::Primary)))
        },
    );
    step(frame, 5, None, main, what_is_in_it())
}

pub(crate) fn going_back(frame: &Frame) -> Html {
    let effect = |which: Icon, title: &str, text: &str| {
        html! {
            div class="spread" { (icon(which)) div class="grow-1" { b { (title) } div class="small" { (text) } } }
        }
    };
    let main = panel(
        "Go back and change an answer?",
        "A change to an answer repeats step 5.",
        html! {
            div class="stack-sm" {
                (effect(Icon::Cross, "The package you made is void", "It stops working. Delete it, and import the new one."))
                (effect(Icon::Refresh, "A new package is made", "With a new key and a new passphrase, shown once."))
                (effect(Icon::Server, "Horizon restarts with the new answers", "This works until you finish. After that, there is no way back."))
            }
            div class="spread foot-rule" { span class="to-right actions" { (link("Stay here", &frame.step(5), Button::Second)) (link("Go back", &frame.step(4), Button::Primary)) } }
        },
    );
    step(frame, 5, None, main, html! {})
}

fn finish_form(frame: &Frame) -> Html {
    html! {
        form method="post" action=(frame.step(6)) class="actions" {
            span class="small" { "Closes setup for good" }
            (submit("Finish setup", Button::Primary))
        }
    }
}

fn when_you_finish() -> Html {
    note_card(
        "When you finish",
        Icon::Check,
        &[
            (
                "Setup closes for good",
                "The setup program stops and cannot start again without root on this machine.",
            ),
            (
                "Horizon keeps running",
                "It answers only to certificates. No restart is needed.",
            ),
        ],
    )
}

pub(crate) fn test_it(frame: &Frame, site: &str, name: &str, checked: &str) -> Html {
    let trouble = |q: &str, a: &str| html! { div class="check" { div class="grow" { b { (q) } div class="what" { (a) } } } };
    let main = panel(
        "Test it, then finish",
        "Sign in once on the real address to check the certificate works. If it does not, only root on this machine can make a new package.",
        html! {
            ol class="rail" {
                li { span class="mark" { "1" } div { b { "Open Horizon in this browser." } small { span class="chip all" { "https://" (site) } } } }
                li { span class="mark" { "2" } div { b { "Choose the certificate " (name) " when the browser asks for one." } } }
                li { span class="mark" { "3" } div { b { "Sign in with your username and password." } } }
            }
            div class="banner" {
                span class="radar" aria-hidden="true" {}
                div { b { "Waiting for your first sign in" } span { "This page checks every few seconds and shows when a sign in has worked. You can finish at any time." } span class="mono dim" { "Last check " (checked) " UTC · no sign in yet" } }
            }
            div class="checks" {
                div class="checks-head" { "If something is wrong" }
                (trouble("The page does not load", "Open the two ports in your firewall or in your provider's panel."))
                (trouble("The browser offers no certificate", "Import the package again, then restart the browser."))
                (trouble("The browser warns about the address", "Import the access CA root, and check the address matches step 3."))
            }
            (onward(Some(&frame.step(5)), finish_form(frame)))
        },
    );
    step(frame, 6, Some(3), main, when_you_finish())
}

pub(crate) fn signed_in(frame: &Frame, name: &str, when: &str, serial: &str) -> Html {
    let main = panel(
        &format!("{name} signed in"),
        "The certificate works on the real address.",
        html! {
            div class="checks" {
                div class="checks-head" { "The sign in" }
                (row(true, "When", &format!("{when} UTC"), None))
                (row(true, "Certificate", serial, None))
            }
            (onward(Some(&frame.step(5)), finish_form(frame)))
        },
    );
    step(frame, 6, None, main, when_you_finish())
}

/// The last page: setup is closed.
pub(crate) fn finished(port: u16, site: &str, name: &str) -> Html {
    let url = format!("https://{site}");
    let body = panel(
        "Setup is finished and closed",
        "It cannot start again without root on this machine.",
        html! {
            div { p class="small" { "Horizon is running at" } span class="chip all" { (url) } }
            div class="stack-sm" {
                div class="spread" { (icon(Icon::Globe)) div class="grow-1" { b { "Open it in the browser that holds your certificate" } div class="small" { "Choose the certificate " (name) " when the browser asks." } } }
                div class="spread" { (icon(Icon::Link)) div class="grow-1" { b { "Close the SSH tunnel" } div class="small" { "This page has served its purpose. It is gone for good." } } }
            }
            (onward(None, link("Open Horizon", &url, Button::Primary)))
        },
    );
    door(port, None, html! { div class="door-narrow" { (body) } })
}

pub(crate) fn enter_code(port: u16, error: &str) -> Html {
    let body = panel(
        "That code was not accepted",
        "The setup link has a code in it. Use the link the installer printed, or type the code here.",
        html! {
            form method="get" action="/setup" class="stack" {
                (field(&Field { name: "code", label: "Setup code", error, mono: true, autofocus: true, ..Field::default() }))
                div { (submit("Try again", Button::Primary)) }
            }
            p class="small" { "The installer printed the code once. It is never logged." }
        },
    );
    door(port, None, html! { div class="door-narrow" { (body) } })
}

/// A page with a message and no way on from here.
pub(crate) fn stop(port: u16, title: &str, text: &str, fix: Option<&str>) -> Html {
    let body = panel(
        title,
        text,
        html! {
            @if let Some(fix) = fix { div { (cmd(fix)) } }
        },
    );
    door(
        port,
        None,
        html! { div class="door-narrow spread" { (icon_lg(Icon::Lock)) (body) } },
    )
}
