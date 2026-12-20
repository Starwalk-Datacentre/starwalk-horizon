//! People and access (the people, add person and manage person boards), and renewal (C7 9).

use sw_store::{Role, State};
use sw_ui::{
    Button, Field, Html, Icon, Tone, banner, button, card, card_flush, field, html, icon,
    import_systems, initials, kv, link, page_head, pill, rail, secret, submit, table, tabs,
};

use super::role_word;

/// The certificate of a person, as their row shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cert {
    /// Days left.
    Days(u64),
    /// When a package was made that has not been used yet.
    Made(u64),
    /// When they were revoked.
    Cut(u64),
}

/// One person, for the list and their own page.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub name: String,
    pub role: Role,
    pub state: State,
    pub cert: Cert,
    pub serial: String,
    pub last: Option<u64>,
    pub you: bool,
}

pub(crate) fn csrf_field(csrf: &str) -> Html {
    html! { input type="hidden" name="csrf" value=(csrf); }
}

pub(crate) fn avatar(name: &str, large: bool) -> Html {
    html! { span class=(if large { "avatar avatar-lg" } else { "avatar" }) { (initials(name)) } }
}

fn cert_cell(cert: Cert, now: u64) -> Html {
    match cert {
        Cert::Days(days) if days <= super::RENEW_AT => {
            html! { span class="mono amber" { (days) " d left, new package offered" } }
        }
        Cert::Days(days) => html! { span class="mono mut" { (days) " d left" } },
        Cert::Made(at) => {
            html! { span class="mono mut" { "Package made " (crate::time::when(at, now)) } }
        }
        Cert::Cut(at) => {
            html! { span class="mono mut" { "On the denylist since " (crate::time::day(at, now)) } }
        }
    }
}

fn login_cell(state: State) -> Html {
    match state {
        State::Active => {
            html! { span class="mut cell" { span class="green" { (icon(Icon::Check)) } "Password set" } }
        }
        State::Pending => pill("Waiting for activation", Tone::Warn),
        State::Revoked => pill("Revoked", Tone::Bad),
    }
}

fn state_pill(state: State) -> Html {
    match state {
        State::Active => pill("Active", Tone::Ok),
        State::Pending => pill("Waiting for activation", Tone::Warn),
        State::Revoked => pill("Revoked", Tone::Bad),
    }
}

/// The tabs of Keys and access.
pub(crate) fn access_tabs(people: usize, keys_page: bool) -> Html {
    let label = format!("People and access · {people}");
    tabs(&[
        ("Signing keys", "/keys", keys_page),
        (label.as_str(), "/people", !keys_page),
    ])
}

fn matrix() -> Html {
    let yes = || html! { span class="green" aria-label="yes" { (icon(Icon::Check)) } };
    let no = || html! { span class="dim" aria-label="no" { (icon(Icon::Cross)) } };
    let row = |what: &str, roles: [bool; 4]| {
        let mut cells = vec![html! { (what) }];
        cells.extend(roles.iter().map(|may| if *may { yes() } else { no() }));
        cells
    };
    table(
        &[
            "What a role may do",
            "Admin",
            "Operator",
            "Viewer",
            "Auditor",
        ],
        &[
            row(
                "See apps, servers and monitoring",
                [true, true, true, false],
            ),
            row(
                "Propose changes, and submit a signature",
                [true, true, false, false],
            ),
            row("Read the audit log and reports", [true, true, true, true]),
            row("Read an app's logs", [true, true, false, false]),
            row("Add and revoke people", [true, false, false, false]),
            row("Change Horizon settings", [true, false, false, false]),
        ],
    )
}

/// The people page.
pub(crate) fn list(entries: &[Entry], org: &str, admin: bool, now: u64) -> Html {
    let active = entries.iter().filter(|e| e.state == State::Active).count();
    let revoked = entries.iter().filter(|e| e.state == State::Revoked).count();
    let rows: Vec<Vec<Html>> = entries
        .iter()
        .map(|e| {
            vec![
                html! { span class="cell" { (avatar(&e.name, false)) span { (e.name) @if e.you { " (you)" } } } },
                html! { span class="chip" { (role_word(e.role)) } },
                cert_cell(e.cert, now),
                login_cell(e.state),
                html! { span class="dim" { @if let Some(at) = e.last { (crate::time::when(at, now)) } @else { "never" } } },
                if admin && e.state != State::Revoked {
                    html! { a class="btn btn-sm" href=(format!("/people/{}", e.name)) { "Manage" (icon(Icon::Chevron)) } }
                } else {
                    html! { span class="dim" { "None" } }
                },
            ]
        })
        .collect();
    let actions = if admin {
        link("Add person", "/add-person", Button::Primary)
    } else {
        html! {}
    };
    html! {
        (page_head("Trust", "Keys and access", "Who can reach Horizon, as what, and with which certificate. A certificate alone opens nothing: everyone also logs in.", actions))
        (access_tabs(entries.len(), false))
        (card_flush("People", &format!("{} people, {active} active", entries.len()), Icon::Users,
            table(&["Person", "Role", "Certificate", "Login", "Last sign in", "Actions"], &rows)))
        div class="row row-stretch" {
            div class="grow-3" {
                (card_flush("What each role may do", "A role limits Horizon. What a person may sign is decided by each server's policy.", Icon::Sliders, matrix()))
            }
            div class="grow-2" {
                (card("Access certificates", "Made by Horizon, for Horizon", Some(Icon::Shield), html! {}, "", html! {
                    (kv(&[
                        ("Issuer", html! { (org) " access CA" }),
                        ("Lifetime", html! { "365 days, a new package is offered at 60 days left" }),
                        ("Revoked", html! { (revoked) ", checked on every request" }),
                        ("CA key", html! { "used only by the issuer's own process" }),
                        ("Trusted for", html! { "Horizon's address only" }),
                    ]))
                    div class="dashed" { "Custom roles with project scopes come later." }
                }))
            }
        }
    }
}

fn role_option(role: Role, chosen: Role) -> Html {
    let value = role.as_str();
    html! { option value=(value) selected[role == chosen] { (role_word(role)) } }
}

/// The form that adds a person.
pub(crate) fn add_form(csrf: &str, name: &str, role: Role, error: &str) -> Html {
    html! {
        (page_head("Trust", "Add person", "They get a package with a certificate and a one time activation code. You never see their password.", link("Back to people", "/people", Button::Second)))
        div class="row" {
            div class="grow-2" {
                (card("Person", "", Some(Icon::Users), html! {}, "", html! {
                    form method="post" action="/add-person" class="stack" {
                        (csrf_field(csrf))
                        (field(&Field { name: "name", label: "Name", value: name, error, hint: "Becomes the name on their certificate. Lowercase letters, digits and hyphens.", mono: true, autofocus: true, ..Field::default() }))
                        div class="field" {
                            label for="role" { "Role" }
                            select class="input" id="role" name="role" {
                                (role_option(Role::Viewer, role))
                                (role_option(Role::Operator, role))
                                (role_option(Role::Auditor, role))
                                (role_option(Role::Admin, role))
                            }
                            span class="hint" { "A Viewer sees servers and monitoring but cannot propose. An Operator can propose. An Admin also manages people." }
                        }
                        (field(&Field { name: "projects", label: "Projects", value: "All projects", hint: "Project scopes come later.", readonly: true, ..Field::default() }))
                        (field(&Field { name: "lifetime", label: "Certificate lifetime", value: "365 days", hint: "A new package is offered when 60 days are left.", readonly: true, ..Field::default() }))
                        div { (submit("Add person", Button::Primary)) }
                    }
                }))
            }
        }
    }
}

/// A package just made, shown once.
#[derive(Debug)]
pub(crate) struct Package<'a> {
    pub name: &'a str,
    /// The path that downloads it, once.
    pub download: &'a str,
    pub passphrase: &'a str,
    /// The activation code of a pending person.
    pub code: Option<&'a str>,
    /// Bytes of the file.
    pub size: usize,
    /// The address people use.
    pub site: &'a str,
    /// Whether it is for the person who is signed in.
    pub you: bool,
}

fn package_card(p: &Package<'_>) -> Html {
    let file = format!("starwalk-access-{}.p12", p.name);
    let size = format!(
        "{}.{} KB · certificate, key, access CA root",
        p.size / 1024,
        (p.size % 1024) * 10 / 1024
    );
    card(
        &format!("Package for {}", p.name),
        "Made on Horizon. It is not stored after you leave this page.",
        Some(Icon::Download),
        html! {},
        "",
        html! {
            div class="stack" {
                div class="banner" {
                    (icon(Icon::File))
                    div class="grow-1" { b class="mono wrap" { (file) } span { (size) } }
                    (link("Download", p.download, Button::Second))
                }
                (secret("Passphrase for the file, shown once", p.passphrase, "Five words. Without them the file cannot be opened."))
                @if let Some(code) = p.code {
                    (secret("Activation code, works once", code, "Expires 24 hours after it was made."))
                    (banner(Tone::Info, "Send them by two different routes", "The file by email or chat, the passphrase and the code by a call or another app. Anyone who gets only one of them can do nothing."))
                }
            }
        },
    )
}

/// The page after a package was made for someone.
pub(crate) fn package(p: &Package<'_>) -> Html {
    let open = format!(
        "{} https://{}",
        if p.you { "Open" } else { "Opens" },
        p.site
    );
    let mut steps = vec![
        if p.you {
            (
                "todo",
                "Import the package",
                "Your browser then has the new certificate.",
                "",
            )
        } else {
            (
                "todo",
                "Imports the package",
                "Their browser then has a certificate.",
                "",
            )
        },
        (
            "todo",
            open.as_str(),
            "The browser asks which certificate to use.",
            "",
        ),
    ];
    if p.code.is_some() {
        steps.push(("todo", "Enters the activation code", "It works once.", ""));
        steps.push(("todo", "Chooses a password", "You never see it.", ""));
    } else if p.you {
        steps.push((
            "todo",
            "Sign in with your password",
            "The old certificate stops working then.",
            "",
        ));
    } else {
        steps.push((
            "todo",
            "Signs in with the password they have",
            "Nothing else changes for them.",
            "",
        ));
    }
    let next = if p.you {
        "What you do next".to_owned()
    } else {
        format!("What {} does next", p.name)
    };
    html! {
        (page_head("Trust", "Package made", "Download it and pass it on now. This page is the only time it is shown.", link("Back to people", "/people", Button::Second)))
        div class="row" {
            div class="grow-3 stack" {
                (package_card(p))
                (card("Importing the file", "", Some(Icon::Key), html! {}, "", import_systems()))
            }
            div class="grow-2" {
                (card(&next, "A few minutes", Some(Icon::Users), html! {}, "", rail(&steps)))
            }
        }
    }
}

/// The page after a password was reset: the new code, once.
pub(crate) fn code_made(name: &str, code: &str) -> Html {
    html! {
        (page_head("Trust", "Password reset", "Their sessions have ended. Their certificate stays and keeps working.", link("Back to people", "/people", Button::Second)))
        div class="row" {
            div class="grow-2" {
                (card(&format!("New activation code for {name}"), "Shown once", Some(Icon::Lock), html! {}, "", html! {
                    div class="stack" {
                        (secret("Activation code, works once", code, "Expires 24 hours after it was made."))
                        p class="mut" { "Give it to them by a call or another app. They open the address, enter it, and choose a new password." }
                    }
                }))
            }
        }
    }
}

fn manage_cards(e: &Entry, csrf: &str) -> Html {
    let base = format!("/people/{}", e.name);
    let package = card(
        "New package",
        "For a lost package or a certificate that is ending",
        Some(Icon::Download),
        html! {},
        "grow-1",
        html! {
            form method="post" action=(format!("{base}/package")) class="stack-sm" {
                (csrf_field(csrf))
                p class="mut" { "Makes a new file and passphrase, shown once, as when a person is added. They import it and keep their password." }
                label class="choice" {
                    input type="radio" name="reason" value="lost" disabled[e.you];
                    span { b { "The package was lost" } small { @if e.you { "Not for yourself here: your session would end at once. Use swh recover." } @else { "The old certificate stops working now." } } }
                }
                label class="choice" {
                    input type="radio" name="reason" value="ending" checked;
                    span { b { "The certificate is about to end" } small { "The old one keeps working until the new one is first used. Then it stops." } }
                }
                div { (submit("Make a new package", Button::Primary)) }
            }
        },
    );
    if e.you {
        return html! {
            div class="row row-stretch" {
                (package)
                (card("Reset password and revoke", "Not for yourself", Some(Icon::Lock), html! {}, "grow-1", html! {
                    p class="mut" { "Another admin can do these. If you lost your password and there is none, root runs swh recover " (e.name) " --reset-password on the Horizon host." }
                }))
            }
        };
    }
    html! {
        div class="row row-stretch" {
            (package)
            (card("Reset password", "For a forgotten password", Some(Icon::Lock), html! {}, "grow-1", html! {
                form method="post" action=(format!("{base}/reset")) class="stack-sm" {
                    (csrf_field(csrf))
                    p class="mut" { "They choose a new password with a new activation code. Their certificate stays and keeps working. You never see the password." }
                    (kv(&[("Their sessions", html! { "end now" }), ("Activation code", html! { "new, works once, 24 hours" })]))
                    div { (submit("Reset password", Button::Second)) }
                }
            }))
            (card("Revoke access", "For someone who has left", Some(Icon::Cross), html! {}, "grow-1 card-danger", html! {
                form method="post" action=(format!("{base}/revoke")) class="stack-sm" {
                    (csrf_field(csrf))
                    p class="mut" { "Ends their access to Horizon now. The certificate goes on the denylist and their sessions end. A person who comes back is added as a new person." }
                    (banner(Tone::Warn, "Their signing key stays in server policies", "Servers keep trusting it until the owner removes it with a policy bundle. Revoking here does not reach any server."))
                    label class="choice" {
                        input type="checkbox" name="confirm" value="yes" required;
                        span { b { "Revoke " (e.name) } small { "This cannot be undone." } }
                    }
                    div { (button("Revoke access", Button::Danger, "what", "revoke")) }
                }
            }))
        }
    }
}

/// One person's page.
pub(crate) fn manage(e: &Entry, org: &str, csrf: &str, now: u64) -> Html {
    let short = match (
        e.serial.get(..4),
        e.serial.get(e.serial.len().saturating_sub(4)..),
    ) {
        (Some(first), Some(last)) if e.serial.len() > 8 => format!("serial {first}…{last}"),
        _ => String::new(),
    };
    let effects = table(
        &["Action", "The certificate", "Sessions", "Password"],
        &[
            vec![
                html! { "New package, lost" },
                html! { "The old one goes on the denylist now" },
                html! { "End" },
                html! { "Unchanged" },
            ],
            vec![
                html! { "New package, ending" },
                html! { "The old one goes on the denylist when the new one is first used" },
                html! { "Stay" },
                html! { "Unchanged" },
            ],
            vec![
                html! { "Reset password" },
                html! { "Unchanged" },
                html! { "End" },
                html! { "A new one, with a new code" },
            ],
            vec![
                html! { "Revoke access" },
                html! { "On the denylist now" },
                html! { "End" },
                html! { "Gone with the person" },
            ],
        ],
    );
    html! {
        (page_head("Trust", &e.name, "Access to Horizon. A change here never changes what a server allows: signing keys are in each server's policy.", link("Back to people", "/people", Button::Second)))
        (card("", "", None, html! {}, "", html! {
            div class="row" {
                div class="spread" { (avatar(&e.name, true)) div { b { (e.name) } div class="small" { (org) } } }
                div class="grow-3" {
                    (kv(&[
                        ("Role", html! { (role_word(e.role)) }),
                        ("State", state_pill(e.state)),
                        ("Certificate", html! { (cert_cell(e.cert, now)) @if !short.is_empty() { " · " span class="mono dim" { (short) } } }),
                        ("Password", html! { @if e.state == State::Active { "Set" } @else { "Not set" } }),
                        ("Last sign in", html! { @if let Some(at) = e.last { (crate::time::when(at, now)) } @else { "never" } }),
                    ]))
                }
            }
        }))
        (manage_cards(e, csrf))
        (card_flush("What each action does", "Nothing here reaches a server", Icon::Log, effects))
    }
}

/// The offer of a new package to someone whose certificate is about to end (C7 9).
pub(crate) fn renew_offer(name: &str, days: u64, csrf: &str) -> Html {
    let title = if days == 1 {
        "Your certificate ends in 1 day".to_owned()
    } else {
        format!("Your certificate ends in {days} days")
    };
    html! {
        (banner(Tone::Warn, &title, "Make a new package now and import it. The old certificate keeps working until you first sign in with the new one."))
        (page_head("Access", "Make a new access package", "A new key, a new certificate and a new passphrase, made on Horizon and shown once.", link("Not now", "/", Button::Ghost)))
        div class="row" {
            div class="grow-2" {
                (card("A new package", "Your password stays as it is", Some(Icon::Download), html! {}, "", html! {
                    form method="post" action="/renew" class="stack-sm" {
                        (csrf_field(csrf))
                        p class="mut" { "If the certificate ends before you do this, an admin makes you a new package, or root runs swh recover " (name) " on the Horizon host." }
                        div { (submit("Make a new package", Button::Primary)) }
                    }
                }))
            }
        }
    }
}
