//! The frames of pages: the app with its menu, the front door without one, and the walk of setup.

use maud::{DOCTYPE, Html, html};

use crate::icons::{Icon, icon, icon_sm, logo};

fn head(title: &str, refresh: Option<u32>) -> Html {
    html! {
        head {
            meta charset="utf-8";
            meta name="viewport" content="width=device-width, initial-scale=1";
            @if let Some(seconds) = refresh { meta http-equiv="refresh" content=(seconds); }
            title { (title) }
            link rel="stylesheet" href="/assets/style.css";
        }
    }
}

/// Up to two letters for a name, as the design's avatars show them.
#[must_use]
pub fn initials(name: &str) -> String {
    let mut parts = name.split('-').filter(|p| !p.is_empty());
    let first = parts.next().and_then(|p| p.chars().next());
    let second = parts.next().and_then(|p| p.chars().next());
    first
        .into_iter()
        .chain(second)
        .collect::<String>()
        .to_uppercase()
}

/// A link of the menu.
#[derive(Clone, Copy, Debug)]
pub struct NavItem<'a> {
    pub key: &'a str,
    pub icon: Icon,
    pub label: &'a str,
    pub href: &'a str,
}

/// A group of links.
#[derive(Clone, Copy, Debug)]
pub struct NavGroup<'a> {
    pub label: &'a str,
    pub items: &'a [NavItem<'a>],
}

/// Who is signed in, at the foot of the menu.
#[derive(Clone, Debug)]
pub struct Who {
    pub name: String,
    pub detail: String,
}

/// One item of the trust bar at the foot of every page.
#[derive(Clone, Debug)]
pub struct StatusItem {
    /// `ok`, `warn`, `plain` or `dim`.
    pub dot: &'static str,
    pub key: &'static str,
    pub value: String,
}

/// The trust bar.
#[derive(Clone, Debug, Default)]
pub struct Status {
    pub items: Vec<StatusItem>,
}

/// A page of the app.
#[derive(Debug)]
pub struct AppShell<'a> {
    pub title: &'a str,
    /// The key of the link that is this page.
    pub active: &'a str,
    pub nav: &'a [NavGroup<'a>],
    pub who: &'a Who,
    pub crumbs: &'a [&'a str],
    pub status: &'a Status,
    /// The session's token against forged forms, for signing out.
    pub csrf: &'a str,
}

fn menu(shell: &AppShell<'_>) -> Html {
    html! {
        @for group in shell.nav {
            div class="side-group" { (group.label) }
            div class="nav" {
                @for item in group.items {
                    a href=(item.href) aria-current=[(item.key == shell.active).then_some("page")] title=(item.label) {
                        (icon(item.icon)) span { (item.label) }
                    }
                }
            }
        }
    }
}

/// The app's frame around a page.
#[must_use]
pub fn app(shell: &AppShell<'_>, body: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="en" {
            (head(shell.title, None))
            body {
                div class="topbar" {
                    span class="brand" { (logo()) "STARWALK" }
                    details class="drawer" {
                        summary { (icon(Icon::Sliders)) "Menu" }
                        nav aria-label="Menu" { (menu(shell)) }
                    }
                }
                div class="shell" {
                    aside class="side" {
                        span class="brand" { (logo()) span { "STARWALK" } }
                        (menu(shell))
                        div class="me" {
                            span class="avatar" { (initials(&shell.who.name)) }
                            div { b { (shell.who.name) } small { (shell.who.detail) } }
                        }
                    }
                    div class="main" {
                        header class="crumbs" {
                            @for (at, crumb) in shell.crumbs.iter().enumerate() {
                                @if at > 0 { span class="slash" { "/" } }
                                span { (crumb) }
                            }
                            form method="post" action="/sign-out" {
                                input type="hidden" name="csrf" value=(shell.csrf);
                                button type="submit" class="btn btn-ghost btn-sm" { "Sign out" }
                            }
                        }
                        main class="content" { div class="inner" { (body) } }
                        footer class="status" {
                            @for item in &shell.status.items {
                                span { i class=(item.dot) {} (item.key) " " b { (item.value) } }
                            }
                            span class="note" { "View and propose here. Signing happens in your terminal." }
                        }
                    }
                }
            }
        }
    }
}

/// The frame of the front door and of setup: no menu.
#[derive(Debug)]
pub struct Door<'a> {
    pub title: &'a str,
    /// Beside the mark: `Sign in`, `Setup`.
    pub label: &'a str,
    /// Small facts on the right of the header.
    pub chips: &'a [&'a str],
    pub foot: &'a str,
    /// Seconds after which the page loads again, for a page that waits.
    pub refresh: Option<u32>,
}

#[must_use]
pub fn door(frame: &Door<'_>, body: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="en" {
            (head(frame.title, frame.refresh))
            body {
                div class="door" {
                    header class="door-head" {
                        span class="brand" { (logo()) "STARWALK" }
                        span class="sep" {}
                        span class="mut" { (frame.label) }
                        div class="chips" { @for chip in frame.chips { span class="chip chip-head" { (chip) } } }
                    }
                    main class="door-body" { (body) }
                    footer class="door-foot" { (icon_sm(Icon::Lock)) (frame.foot) }
                }
            }
        }
    }
}

const STEPS: [&str; 6] = [
    "Organisation",
    "Login",
    "Address",
    "Apps",
    "Access",
    "Finish",
];

/// Six stars joined by a line: the walk from the first star to the sign in.
#[must_use]
pub fn stepper(current: usize) -> Html {
    html! {
        ol class="stepper" {
            @for (at, name) in STEPS.iter().enumerate() {
                @let step = at + 1;
                li class=(if step < current { "done" } else if step == current { "now" } else { "" })
                    aria-current=[(step == current).then_some("step")] {
                    svg class="star" viewBox="-14 -14 28 28" aria-hidden="true" {
                        path d="M0,-10 L2.6,-2.6 L10,0 L2.6,2.6 L0,10 L-2.6,2.6 L-10,0 L-2.6,-2.6 Z" {}
                    }
                    div { small { "STEP " (step) } span { (name) } }
                }
            }
        }
    }
}

/// A card beside a step: what the page is, in a few words.
#[must_use]
pub fn note_card(title: &str, which: Icon, rows: &[(&str, &str)]) -> Html {
    html! {
        div class="note-card" {
            div class="note-title" { (icon_sm(which)) (title) }
            @for (head, text) in rows {
                div { @if !head.is_empty() { b { (head) } } p { (text) } }
            }
        }
    }
}

/// A step of setup: the stepper, the step's panel and the cards beside it.
#[must_use]
pub fn setup_page(frame: &Door<'_>, current: usize, main: Html, aside: Html) -> Html {
    door(
        frame,
        html! {
            (stepper(current))
            div class="walk" {
                (main)
                div class="aside" { (aside) }
            }
        },
    )
}
