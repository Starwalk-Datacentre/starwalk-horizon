//! The front door: sign in and activation, which only a browser with a certificate ever sees (C7 6 and 7).

use sw_password::Broken;
use sw_store::SessionRule;
use sw_ui::door::{Light, before, enter, password, said};
use sw_ui::page::{field, many};
use sw_ui::{Html, html};

/// What is said above the sign in form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Notice {
    None,
    /// The session is over (C7 7.2), and how long one lasts now, if that can be read.
    Ended(Option<SessionRule>),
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
    pub org: &'a str,
    pub person: &'a str,
    pub token: &'a str,
    /// Days left of their certificate.
    pub days: u64,
}

impl Visitor<'_> {
    fn line(&self) -> Html {
        html! { p { (self.org) ", as " b { (self.person) } "." } }
    }

    /// The token of the form, and the name for a password manager. The name is never read: the certificate says it.
    fn fields(&self) -> Html {
        html! {
            input type="hidden" name="t" value=(self.token);
            input class="hid" type="text" name="username" value=(self.person) autocomplete="username" readonly tabindex="-1" aria-hidden="true";
        }
    }
}

fn notice(notice: Notice) -> Html {
    match notice {
        Notice::None => html! {},
        Notice::Ended(rule) => {
            let length = rule.map_or_else(String::new, |rule| {
                format!(" A session lasts {}.", super::settings::said(rule))
            });
            said(false, &format!("You were signed out.{length}"))
        }
        Notice::Wrong => said(
            true,
            "Wrong password. After 5 wrong passwords, sign-in is locked for 15 minutes.",
        ),
        Notice::Locked(until) => said(
            true,
            &format!(
                "Sign-in is locked until {} UTC, after 5 wrong passwords.",
                crate::time::hm(until)
            ),
        ),
        Notice::Rate(wait) => said(
            true,
            &format!(
                "Too many wrong passwords on this Horizon. Try again in {}.",
                many(usize::try_from(wait).unwrap_or(60), "second")
            ),
        ),
        Notice::Stale => said(true, "This form has expired. Nothing was sent. Try again."),
    }
}

/// The sign in page.
pub(crate) fn sign_in(visitor: &Visitor<'_>, state: Notice) -> Html {
    let light = match state {
        Notice::None | Notice::Ended(_) => Light::Rises,
        _ => Light::Stays,
    };
    before(
        "Sign in",
        light,
        html! {
            (visitor.line())
            (notice(state))
            @if !matches!(state, Notice::Locked(_)) {
                form method="post" action="/sign-in" {
                    (visitor.fields())
                    (password("Password", "current-password", "", "", true))
                    (enter("Sign in"))
                }
            }
            p class="after" {
                @if visitor.days <= super::RENEW_AT { "Your access expires in " (many(usize::try_from(visitor.days).unwrap_or(0), "day")) ". You can renew it after you sign in." }
                @else { "Forgot your password? An Admin can reset it." }
            }
        },
    )
}

fn rule(broken: &Broken) -> &'static str {
    match broken {
        Broken::Short(_) => "It needs at least 12 characters.",
        Broken::Long => "It can have at most 128 characters.",
        Broken::Common => "It is one of the 10,000 most common passwords.",
        Broken::Username => "It cannot be your username.",
    }
}

/// The activation page of a pending person.
pub(crate) fn activate(visitor: &Visitor<'_>, typed: &str, state: &Code) -> Html {
    let wrong = match state {
        Code::Wrong(1) => "Wrong code. 1 try left.".to_owned(),
        Code::Wrong(left) => format!("Wrong code. {left} tries left."),
        _ => String::new(),
    };
    let refused = match state {
        Code::Refused(broken) => broken.iter().map(rule).collect::<Vec<_>>().join(" "),
        _ => String::new(),
    };
    before(
        "Set password",
        if *state == Code::Fresh {
            Light::Rises
        } else {
            Light::Stays
        },
        html! {
            (visitor.line())
            @if *state == Code::Void {
                (said(true, "This activation code can no longer be used. It was used, is older than 24 hours, or was entered wrongly 5 times."))
                p class="after" { "Ask an Admin for a new code. Your certificate stays valid." }
            } @else {
                form method="post" action="/activate" {
                    (visitor.fields())
                    (field(html! { "Activation code" }, "code", typed, "You get it from your Admin.", true, &wrong))
                    (password("New password", "new-password", "At least 12 characters.", &refused, !refused.is_empty()))
                    (enter("Set password and sign in"))
                }
            }
        },
    )
}
