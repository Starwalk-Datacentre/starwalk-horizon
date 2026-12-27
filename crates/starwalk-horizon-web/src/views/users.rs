//! The users (docs/ui-plan.md section 8): all of them, one with their access and their signing keys, how to invite one,
//! and what is handed over (C7 5, 6 and 9). Only an Admin sees who has access and changes it. Everybody has their own
//! page, and only the owner of a key adds or removes it.

use sw_store::{Role, State};
use sw_text::KeyKind;
use sw_ui::page::{
    Sign, Weight, block, choose_one, command, face, face_big, facts, field, handed, head, many,
    note, state, state_pill, thing, view_all,
};
use sw_ui::press::{Act, Ask, Form, Look, adds, asks, go, submit};
use sw_ui::{Html, Icon, html};

use super::activity::{Event, short};
use super::scene::Scene;
use super::{CERT_LIFE, role_word};
use crate::time::{ago, day, hm};

/// The most keys one person registers (C8 6, `starwalk-keys`).
pub(crate) const MOST_KEYS: usize = 4;
/// From this many days on, the end of an access is said in amber.
pub(crate) const SOON: u64 = 14;

/// A signing key of somebody.
#[derive(Clone, Debug)]
pub(crate) struct Key {
    /// Its name in the address of a form: the start of its digest.
    pub id: String,
    /// What its owner calls it, or what it is.
    pub name: String,
    pub kind: KeyKind,
    /// As `ssh-keygen -lf` prints it, so that a person can check which key this is.
    pub fingerprint: String,
    pub added: u64,
}

/// One user.
#[derive(Clone, Debug)]
pub(crate) struct User {
    pub name: String,
    pub role: Role,
    pub state: State,
    /// When their state changed last. For an active one that is when they set their password.
    pub changed: u64,
    /// When the certificate was made that they use, or are to use.
    pub issued: Option<u64>,
    pub serial: String,
    /// A new package was made for them, and they have not used it yet.
    pub renewed: bool,
    pub code_until: u64,
    pub last: Option<u64>,
    pub you: bool,
    pub keys: Vec<Key>,
}

impl User {
    fn address(&self) -> String {
        format!("/users/{}", self.name)
    }

    fn expires(&self) -> Option<u64> {
        self.issued.map(|issued| issued.saturating_add(CERT_LIFE))
    }

    /// Whether their access ends soon. A new package that waits for them takes care of it.
    fn soon(&self, now: u64) -> bool {
        self.state == State::Active
            && !self.renewed
            && self
                .expires()
                .is_none_or(|at| at.saturating_sub(now) / 86_400 <= SOON)
    }

    /// The word for somebody who cannot sign in yet, and what is the matter with their code.
    fn waits(&self, now: u64) -> (&'static str, String) {
        let word = if self.last.is_some() {
            "Password reset"
        } else {
            "Invited"
        };
        let code = if self.code_until <= now {
            "Activation code expired".to_owned()
        } else {
            format!("Code valid until {} UTC", hm(self.code_until))
        };
        (word, code)
    }

    fn access(&self, now: u64) -> Html {
        match self.state {
            State::Pending => {
                let (word, code) = self.waits(now);
                html! { (state(Sign::Warn, word)) small { (code) } }
            }
            State::Revoked => html! { "Revoked" small { (day(self.changed, now)) } },
            State::Active => html! {
                @match self.expires() {
                    Some(at) => {
                        span class=[self.soon(now).then_some("amber")] { "Expires " (day(at, now)) }
                        small { (left(at, now)) }
                    }
                    None => span class="amber" { "No certificate" },
                }
            },
        }
    }
}

/// `in 170 days`.
fn left(at: u64, now: u64) -> String {
    match at.saturating_sub(now) / 86_400 {
        0 if at <= now => "expired".to_owned(),
        0 => "today".to_owned(),
        days => format!("in {}", many(usize::try_from(days).unwrap_or(0), "day")),
    }
}

/// What a role may do, in a line (C7 8).
const fn may(role: Role) -> &'static str {
    match role {
        Role::Admin => "Runs apps, and manages users and servers",
        Role::Operator => "Runs apps, reads logs, requests changes",
        Role::Viewer => "Sees apps and servers",
        Role::Auditor => "Reads the activity and the reports",
    }
}

const ROLES: [Role; 4] = [Role::Viewer, Role::Operator, Role::Auditor, Role::Admin];

fn revoke(user: &User, csrf: &str, look: Look) -> Html {
    asks(
        &Ask {
            id: &format!("revoke_{}", user.name),
            act: Act::Revoke,
            of: &user.name,
            what: "They are signed out now and cannot sign in again. The name cannot be used again. Servers keep trusting their security keys until root removes them there.",
            form: Form {
                to: &format!("{}/revoke", user.address()),
                csrf,
                back: "",
            },
        },
        look,
    )
}

fn row(user: &User, admin: bool, csrf: &str, now: u64) -> Html {
    let names: Vec<&str> = user.keys.iter().map(|key| key.name.as_str()).collect();
    html! {
        tr role="row" class="row" {
            th role="rowheader" scope="row" class="c-name" {
                a href=(user.address()) { (face(&user.name)) span { b { (user.name) } @if user.you { small { "You" } } } }
            }
            td role="cell" class="c-role" { (role_word(user.role)) small { (may(user.role)) } }
            td role="cell" class="c-keys" { @if names.is_empty() { "None" } @else { (names.len()) small { (names.join(", ")) } } }
            td role="cell" class="c-state" { (user.access(now)) }
            td role="cell" class="c-seen" { @match user.last { Some(at) => (ago(at, now)), None => "Never" } }
            td role="cell" class="c-acts" { div {
                @if admin && !user.you {
                    (go(&format!("Renew access of {}", user.name), Some(Icon::Shield), &format!("{}/renew", user.address()), Look::Row))
                    (revoke(user, csrf, Look::Row))
                }
            } }
        }
    }
}

/// All users, and below them those whose access was revoked.
pub(crate) fn list(scene: &Scene<'_>, users: &[User]) -> Html {
    let (admin, now) = (scene.admin, scene.now);
    let csrf = scene.ctx.signed.csrf();
    let (gone, here): (Vec<&User>, Vec<&User>) =
        users.iter().partition(|user| user.state == State::Revoked);
    html! {
        (head("Users", html! { (many(here.len(), "user")) ". Sign-in requires a certificate and a password." }, html! {
            @if admin { (adds("Invite user", "/invite-user", Look::Main)) }
        }))
        table class="tbl people" role="table" {
            thead role="rowgroup" { tr role="row" {
                @for (word, class) in [("Name", "c-name"), ("Role", "c-role"), ("Security keys", "c-keys"), ("Access", "c-state"), ("Last sign-in", "c-seen")] {
                    th role="columnheader" scope="col" class=(class) { (word) }
                }
                th role="columnheader" class="c-acts" { span class="hid" { "Actions" } }
            } }
            tbody role="rowgroup" { @for user in here { (row(user, admin, &csrf, now)) } }
        }
        @if !gone.is_empty() {
            (block("Revoked", html! {}, html! {
                p class="mut" {
                    @for (at, user) in gone.iter().enumerate() {
                        @if at > 0 { ", " } a href=(user.address()) { (user.name) } " on " (day(user.changed, now))
                    }
                }
            }))
        }
    }
}

/// The keys of a user. What a server does with one is not known here, and never decided here.
fn keys(scene: &Scene<'_>, user: &User) -> Html {
    let own = user.you && user.state != State::Revoked;
    let (csrf, now) = (scene.ctx.signed.csrf(), scene.now);
    let one = user.keys.len() == 1;
    let full = user.keys.len() >= MOST_KEYS;
    let right = html! {
        @if own && full { span class="mut" { "4 of 4 registered" } }
        @else if own { (adds("Add security key", "/keys/add", if user.keys.is_empty() && scene.writer { Look::Main } else { Look::Outlined })) }
    };
    html! {
        @if own && one && scene.writer {
            (note(Weight::Warn, "Only one security key", html! {
                p { "If it is lost or breaks, you cannot approve anything until root adds a new one on every server. Add a second key and keep it in a safe place." }
            }, html! {}))
        }
        (block("Security keys", right, html! {
            @if user.keys.is_empty() {
                p class="none" { @if own { "None yet. A security key approves changes and signs you in with sw." } @else { "None." } }
            } @else {
                table class="tbl plain" {
                    thead { tr {
                        th scope="col" { "Name" } th scope="col" class="c-wide" { "Type" } th scope="col" class="c-wide" { "Added" }
                        @if own { th class="c-acts" { span class="hid" { "Actions" } } }
                    } }
                    tbody { @for key in &user.keys { tr {
                        th scope="row" { (key.name) small class="print" { (key.fingerprint) } }
                        td class="c-wide" { @match key.kind {
                            KeyKind::Hardware => "Security key",
                            KeyKind::Software => (state(Sign::Warn, "Software key")),
                        } }
                        td class="c-wide" { (day(key.added, now)) }
                        @if own { td class="c-acts" { div {
                            // The only one is replaced and never just removed, or nobody could approve.
                            @if one {
                                button type="button" class="ib bad" disabled aria-label=(format!("Remove {}: it is your only key, add another one first", key.name)) title="Your only key. Add another one first" { (sw_ui::icon(Icon::Trash)) }
                            } @else {
                                (asks(&Ask {
                                    id: &format!("unkey_{}", key.id),
                                    act: Act::RemoveKey,
                                    of: &key.name,
                                    what: "It no longer signs you in with sw. A server that trusts it keeps doing so until root removes it there.",
                                    form: Form { to: &format!("/keys/{}/remove", key.id), csrf: &csrf, back: "" },
                                }, Look::Row))
                            }
                        } } }
                    } } }
                }
            }
            p class="under" {
                @if own { "Each server has its own list of the keys that it accepts. Root adds yours there." }
                @else { "Only " (user.name) " can change them. Each server has its own list of the keys that it accepts." }
            }
        }))
    }
}

fn access(scene: &Scene<'_>, user: &User) -> Html {
    let now = scene.now;
    let pending = user.state == State::Pending;
    let certificate = match user.expires() {
        _ if user.state == State::Revoked => html! { "Revoked on " (day(user.changed, now)) },
        Some(_) if pending && user.last.is_none() => html! { "Not used yet" },
        Some(at) => html! { "Expires " (day(at, now)) ", " (left(at, now)) },
        None => html! { "None" },
    };
    let mut list = vec![("Certificate", certificate)];
    if !user.serial.is_empty() {
        list.push(("Serial", html! { code { (user.serial) } }));
    }
    if user.renewed {
        list.push((
            "New file",
            html! { "Made, not used yet. The certificate above works until then." },
        ));
    }
    match user.state {
        State::Active => {
            list.push(("Password", html! { "Set on " (day(user.changed, now)) }));
        }
        State::Pending => list.push(("Password", html! { "Not set. " (user.waits(now).1) "." })),
        State::Revoked => {}
    }
    list.push((
        "Last sign-in",
        html! { @match user.last { Some(at) => (ago(at, now)), None => "Never" } },
    ));
    html! {
        (facts(&list))
        @if scene.admin && user.state != State::Revoked {
            div class="acts low" {
                @if user.you {
                    p class="under" { "If you forget your password, another Admin can reset it, or root on the machine of Horizon:" }
                    (command(&format!("sudo swh recover {} --reset-password", user.name)))
                } @else {
                    (asks(&Ask {
                        id: "reset",
                        act: Act::Reset,
                        of: &user.name,
                        what: "They are signed out now, and choose a new password with an activation code that you get next. Their certificate keeps working.",
                        form: Form { to: &format!("{}/reset", user.address()), csrf: &scene.ctx.signed.csrf(), back: "" },
                    }, Look::Outlined))
                }
            }
        }
    }
}

/// One user.
pub(crate) fn one(scene: &Scene<'_>, user: &User, events: &[Event<'_>]) -> Html {
    let now = scene.now;
    let csrf = scene.ctx.signed.csrf();
    let soon = user.soon(now);
    let manages = scene.admin && user.state != State::Revoked;
    let pill = html! {
        @match user.state {
            State::Pending => (state_pill(Sign::Warn, user.waits(now).0)),
            State::Revoked => (state_pill(Sign::Off, "Revoked")),
            State::Active => {}
        }
    };
    let line = html! {
        (role_word(user.role)) ". "
        @if user.you { "This is you." } @else {
            @match user.last { Some(at) => { "Last sign-in " (ago(at, now)) "." }, None => "Never signed in." }
        }
    };
    let acts = html! {
        @if manages && !user.you { (revoke(user, &csrf, Look::Outlined)) }
        @if manages && !user.you || user.you && (scene.admin || soon) {
            (go("Renew access", Some(Icon::Shield), &if user.you && !scene.admin { "/renew".to_owned() } else { format!("{}/renew", user.address()) }, if soon { Look::Main } else { Look::Outlined }))
        }
    };
    let page = format!("/activity?by={}", user.name);
    html! {
        (thing(face_big(&user.name), &user.name, pill, line, acts))
        @if soon && !user.you {
            (note(Weight::Warn, &format!("Access of {} expires {}", user.name, user.expires().map_or_else(|| "today".to_owned(), |at| left(at, now))), html! {
                p { "After that they can no longer sign in. Renew it, and give them the new file." }
            }, html! {}))
        }
        div class="split" {
            div {
                (keys(scene, user))
                (block("Recent activity", html! { @if !events.is_empty() { (view_all(&page, &format!("activity of {}", user.name))) } }, short(events, scene.opens(), now)))
            }
            aside {
                (block("Access", html! {}, access(scene, user)))
                (block("Role", html! {}, html! {
                    p { (role_word(user.role)) } p class="under" { (may(user.role)) ". What they may approve is decided by each server." }
                }))
            }
        }
    }
}

/// The page that adds a user.
pub(crate) fn invite(csrf: &str, name: &str, role: Role, wrong: &str) -> Html {
    let roles: Vec<(&str, &str, &str, bool)> = ROLES
        .iter()
        .map(|one| (one.as_str(), role_word(*one), may(*one), *one == role))
        .collect();
    html! {
        (head("Invite user", html! { "Creates a certificate file and an activation code. You hand them over yourself." }, html! {}))
        div class="split" {
            div {
                form method="post" action="/invite-user" {
                    input type="hidden" name="csrf" value=(csrf);
                    (field(html! { "Name" }, "name", name, "Lowercase letters, digits and hyphens.", true, wrong))
                    (choose_one("Role", "role", &roles))
                    div class="acts" { (submit(Act::Invite, Look::Main)) (go("Cancel", None, "/users", Look::Plain)) }
                }
            }
            aside {
                (block("First sign-in", html! {}, html! {
                    ol class="how" {
                        li { "Import the certificate file with its passphrase. Without it, Horizon cannot be opened." }
                        li { "Open Horizon and enter the activation code." }
                        li { "Choose a password. Nobody else sees it." }
                    }
                }))
                (block("Roles", html! {}, html! {
                    p class="mut" { "A role applies to Horizon only. Each server has its own list of who approves what." }
                }))
            }
        }
    }
}

/// The page that makes a new package for somebody.
pub(crate) fn renew(user: &User, csrf: &str, wrong: &str) -> Html {
    let base = user.address();
    html! {
        (head(&format!("Renew access of {}", user.name), html! { "Creates a new certificate file. Their password and role stay the same." }, html! {}))
        div class="split" {
            div {
                form method="post" action=(format!("{base}/renew")) {
                    input type="hidden" name="csrf" value=(csrf);
                    @if !wrong.is_empty() { p class="err" role="alert" { (wrong) } }
                    @if user.state == State::Pending {
                        input type="hidden" name="reason" value="lost";
                        p class="mut" { "They have not signed in with it yet, so the earlier file and code stop working now. You get a new file and a new code." }
                    } @else if user.you {
                        input type="hidden" name="reason" value="ending";
                        p class="mut" { "Your present certificate works until you first sign in with the new one." }
                    } @else {
                        (choose_one("What happens to the present certificate", "reason", &[
                            ("ending", "It works until the new one is used", "When it expires soon.", true),
                            ("lost", "It stops now", "When the file or the computer was lost. They are signed out.", false),
                        ]))
                    }
                    div class="acts" { (submit(Act::Renew, Look::Main)) (go("Cancel", None, &base, Look::Plain)) }
                }
            }
        }
    }
}

/// The offer of a new package to somebody whose own certificate ends (C7 9).
pub(crate) fn renew_own(days: u64, csrf: &str) -> Html {
    let title = match days {
        0 => "Your access expires today".to_owned(),
        days => format!(
            "Your access expires in {}",
            many(usize::try_from(days).unwrap_or(0), "day")
        ),
    };
    html! {
        (head(&title, html! { "Create a new certificate file now and import it. Your password stays the same." }, html! {}))
        div class="split" {
            div {
                form method="post" action="/renew" {
                    input type="hidden" name="csrf" value=(csrf);
                    p class="mut" { "The present certificate works until you first sign in with the new one. If it expires before that, only an Admin can let you in again, or root on the machine of Horizon." }
                    div class="acts" { (submit(Act::Renew, Look::Main)) (go("Not now", None, "/", Look::Plain)) }
                }
            }
        }
    }
}

/// What was just made for somebody, shown once.
#[derive(Debug)]
pub(crate) struct Package<'a> {
    pub name: &'a str,
    /// The path that downloads it, once.
    pub download: &'a str,
    pub passphrase: &'a str,
    /// The activation code of somebody who has no password.
    pub code: Option<&'a str>,
    /// The address people use.
    pub site: &'a str,
    /// Whether it is for the person who is signed in.
    pub you: bool,
}

const CODE: &str = "Activation code, valid for 24 hours";

/// The page after a package was made.
pub(crate) fn package(p: &Package<'_>) -> Html {
    let file = format!("starwalk-access-{}.p12", p.name);
    let mut rows = vec![
        (
            "Certificate file",
            html! { code { (file) } },
            Some(go("Download", Some(Icon::Download), p.download, Look::Main)),
        ),
        (
            "Passphrase",
            html! { code class="secret" { (p.passphrase) } },
            None,
        ),
    ];
    if let Some(code) = p.code {
        rows.push((CODE, html! { code class="secret" { (code) } }, None));
    }
    let title = if p.you {
        "Your new access".to_owned()
    } else {
        format!("Access for {}", p.name)
    };
    let last = match (p.you, p.code.is_some()) {
        (_, true) => "Enter the activation code and choose a password.",
        (true, false) => {
            "Sign in with your password. The earlier certificate stops working then, if it still does."
        }
        (false, false) => "Sign in with the password they have.",
    };
    html! {
        (head(&title, html! { "Shown only once. Download the file before you leave this page." }, go("Done", None, &format!("/users/{}", p.name), Look::Outlined)))
        (handed(&rows))
        @if !p.you {
            p class="under" { "Send the file by mail or chat, and " @if p.code.is_some() { "the passphrase and the code" } @else { "the passphrase" } " by phone. Who gets only one of them can do nothing with it." }
        }
        (block(if p.you { "What to do next" } else { "What they do next" }, html! {}, html! {
            ol class="how" {
                li { "Import the file with its passphrase." }
                li { "Open " code { "https://" (p.site) } " and choose the new certificate when the browser asks." }
                li { (last) }
            }
        }))
        (block("How to import the file", html! {}, sw_ui::page::import_systems()))
    }
}

/// The page after a password was reset: the new code, once.
pub(crate) fn code_made(name: &str, code: &str) -> Html {
    html! {
        (head(&format!("Password of {name} is reset"), html! { "Shown only once. Their sessions have ended, and their certificate keeps working." }, go("Done", None, &format!("/users/{name}"), Look::Outlined)))
        (handed(&[(CODE, html! { code class="secret" { (code) } }, None)]))
        p class="under" { "Give it to them by phone. They open Horizon, enter it and choose a new password." }
    }
}

/// The page where somebody adds a key of their own. `typed` is its name and its line.
pub(crate) fn add_key(
    csrf: &str,
    to: &str,
    software: bool,
    typed: (&str, &str),
    wrong: &str,
) -> Html {
    let hint = if software {
        "The line in the .pub file. This Horizon also takes software keys, and labels them."
    } else {
        "The line in the .pub file. It begins with sk-ssh-ed25519 or sk-ecdsa-sha2."
    };
    html! {
        (head("Add security key", html! { "It approves changes, and signs you in with sw. Up to 4 per user." }, html! {}))
        div class="split" {
            div {
                form method="post" action="/keys/add" {
                    input type="hidden" name="csrf" value=(csrf);
                    (field(html! { "Name" }, "name", typed.0, "Optional, to tell your keys apart, such as Desk or Spare.", false, ""))
                    (field(html! { "Public key" }, "key", typed.1, hint, true, wrong))
                    div class="acts" { (submit(Act::AddKey, Look::Main)) (go("Cancel", None, to, Look::Plain)) }
                }
            }
            aside {
                (block("How to get the line", html! {}, html! {
                    ol class="how" {
                        li { "Plug the security key into your computer." }
                        li { "Create the key pair, and touch the key when it blinks:" (command("ssh-keygen -t ed25519-sk")) }
                        li { "Print the public half:" (command("cat ~/.ssh/id_ed25519_sk.pub")) }
                    }
                    p class="under" { "On a Mac this needs the OpenSSH of Homebrew." }
                }))
                (block("On the servers", html! {}, html! {
                    p class="mut" { "A server accepts the key once root has added it to the policy there. Horizon cannot do that." }
                }))
            }
        }
    }
}
