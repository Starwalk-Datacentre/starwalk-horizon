//! The front door: sign in and activation, which only a browser with a certificate ever sees (C7 6 and 7).

use sw_password::Broken;
use sw_ui::{Button, Door, Field, Html, Icon, Tone, banner, field, html, icon, logo, submit};

use crate::state::App;

/// What is said above the sign in form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Notice {
    None,
    /// The session is over (C7 7.2).
    Ended,
    Wrong,
    /// Until when, in seconds since 1970.
    Locked(u64),
    /// How many seconds to wait.
    Rate(u64),
    /// The form was not one of ours, or is from before a restart.
    Stale,
}

/// What the activation form says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Code {
    Fresh,
    /// How many tries are left.
    Wrong(u32),
    /// Used, too old, or tried wrongly 5 times.
    Void,
    /// The code is right, and the password breaks these rules.
    Refused(Vec<Broken>),
}

/// Who is at the door, and their form token.
#[derive(Debug)]
pub(crate) struct Visitor<'a> {
    pub person: &'a str,
    pub token: &'a str,
    /// Days left of their certificate.
    pub days: u64,
}

fn frame(app: &App, label: &str, body: Html) -> Html {
    let site = app.site();
    let chips = [site.as_str(), "Certificate accepted"];
    sw_ui::door(
        &Door {
            title: &format!("{label} · {}", app.config.org),
            label,
            chips: &chips,
            foot: "A session belongs to the certificate that opened it. Signing a change still needs your hardware key, in the terminal.",
            refresh: None,
        },
        body,
    )
}

fn certificate(app: &App, visitor: &Visitor<'_>) -> Html {
    let ending = visitor.days <= super::RENEW_AT;
    let tone = if ending { Tone::Warn } else { Tone::Ok };
    let line = format!(
        "{} · {} access CA · {} days left",
        visitor.person, app.config.org, visitor.days
    );
    banner(tone, "Certificate accepted", &line)
}

fn card(app: &App, title: &str, sub: &str, body: Html) -> Html {
    html! {
        section class="panel" {
            span class="brand" { (logo()) (app.config.org.to_uppercase()) }
            div { h1 { (title) } p class="mut" { (sub) } }
            (body)
        }
    }
}

fn point(which: Icon, title: &str, text: &str) -> Html {
    html! {
        div class="grow-1 spread" { (icon(which)) div class="grow-1" { b { (title) } p class="small" { (text) } } }
    }
}

/// The sign in page.
pub(crate) fn sign_in(app: &App, visitor: &Visitor<'_>, notice: Notice) -> Html {
    let lost = "Lost your certificate or your password? Ask an admin. There is no reset by email.";
    let said = match notice {
        Notice::None => html! {},
        Notice::Ended => banner(
            Tone::Info,
            "You were signed out",
            "A session ends after 30 minutes without use, and after 12 hours in all. Sign in again to carry on.",
        ),
        Notice::Wrong => banner(
            Tone::Bad,
            "That did not work",
            "Check your password and try again. Five wrong tries lock sign in for 15 minutes.",
        ),
        Notice::Locked(until) => banner(
            Tone::Warn,
            "Sign in is locked",
            &format!(
                "Five wrong passwords in 15 minutes. It opens again at {} UTC. If you lost your password, ask an admin.",
                crate::time::hm(until)
            ),
        ),
        Notice::Rate(wait) => banner(
            Tone::Warn,
            "Too many attempts right now",
            &format!(
                "This server has had many wrong passwords in the last minute. Wait {wait} seconds, then try again."
            ),
        ),
        Notice::Stale => banner(
            Tone::Warn,
            "This form is out of date",
            "Nothing was sent. Try again.",
        ),
    };
    let locked = matches!(notice, Notice::Locked(_));
    let body = html! {
        div class="door-narrow stack" {
            (card(app, "Sign in", "Your certificate got you this far. Now prove it is you.", html! {
                (said)
                (certificate(app, visitor))
                form method="post" action="/sign-in" class="stack" {
                    input type="hidden" name="t" value=(visitor.token);
                    (field(&Field { name: "username", label: "Username", value: visitor.person, hint: "From your certificate.", mono: true, readonly: true, autocomplete: "username", ..Field::default() }))
                    (field(&Field { name: "password", label: "Password", kind: "password", autocomplete: "current-password", autofocus: true, readonly: locked, ..Field::default() }))
                    @if locked {
                        button type="button" class="btn btn-wide" disabled { "Locked for now" }
                    } @else {
                        (submit("Sign in", Button::Wide))
                    }
                }
                @if visitor.days <= super::RENEW_AT {
                    p class="small" { "Your certificate ends soon. After you sign in, the page offers a new package." }
                } @else {
                    p class="small" { (lost) }
                }
            }))
        }
        div class="row foot-rule" {
            (point(Icon::Lock, "No certificate, no page", "A browser without one is refused before it sees anything, not even this form."))
            (point(Icon::Key, "A stolen certificate opens nothing", "The login is still in the way, and it limits tries."))
            (point(Icon::Shield, "A stolen password opens nothing", "The login cannot be reached without a certificate."))
        }
    };
    frame(app, "Sign in", body)
}

fn rules(broken: &[Broken]) -> Html {
    let kept = |rule: fn(&Broken) -> bool| !broken.iter().any(rule);
    let lines = [
        (
            kept(|b| matches!(b, Broken::Short(_) | Broken::Long)),
            "12 to 128 characters",
        ),
        (
            kept(|b| matches!(b, Broken::Common)),
            "Not one of the 10,000 most common passwords",
        ),
        (kept(|b| matches!(b, Broken::Username)), "Not your username"),
    ];
    html! {
        div class="note-card" {
            @for (ok, rule) in lines {
                div class="spread" {
                    @if ok { span class="green" { (icon(Icon::Check)) } span class="mut" { (rule) } }
                    @else { span class="red" { (icon(Icon::Cross)) } span { (rule) } }
                }
            }
        }
    }
}

/// The activation page of a pending person.
pub(crate) fn activate(app: &App, visitor: &Visitor<'_>, typed: &str, state: &Code) -> Html {
    let void = *state == Code::Void;
    let error = match state {
        Code::Wrong(1) => "That code did not work. 1 try left.".to_owned(),
        Code::Wrong(left) => format!("That code did not work. {left} tries left."),
        _ => String::new(),
    };
    let password_error = match state {
        Code::Refused(broken) if broken.contains(&Broken::Common) => {
            "That password is on the list of the 10,000 most common ones."
        }
        Code::Refused(_) => "That password breaks a rule.",
        _ => "",
    };
    let body = html! {
        div class="door-narrow" {
            (card(app, "Activate your account", "Your admin gave you a code. Use it once, then choose your own password.", html! {
                @if void {
                    (banner(Tone::Bad, "This code can no longer be used", "It was used already, it is more than 24 hours old, or it was tried wrongly 5 times. Ask an admin for a new one. Your certificate is fine."))
                }
                (certificate(app, visitor))
                form method="post" action="/activate" class="stack" {
                    input type="hidden" name="t" value=(visitor.token);
                    (field(&Field { name: "code", label: "Activation code", value: typed, error: &error, hint: "Works once and expires 24 hours after it was made.", mono: true, readonly: void, autofocus: !void, ..Field::default() }))
                    (field(&Field { name: "password", label: "Choose a password", kind: "password", error: password_error, hint: "At least 12 characters.", autocomplete: "new-password", readonly: void, ..Field::default() }))
                    @if let Code::Refused(broken) = state { (rules(broken)) }
                    @if void {
                        button type="button" class="btn btn-wide" disabled { "Activate and sign in" }
                    } @else {
                        (submit("Activate and sign in", Button::Wide))
                    }
                }
                p class="small" { "Your admin never sees your password." }
            }))
        }
    };
    frame(app, "Activate", body)
}
