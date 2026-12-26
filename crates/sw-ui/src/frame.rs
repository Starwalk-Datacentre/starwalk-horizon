//! The frames of pages: the app with its menu, the front door without one, and the walk of setup.

use maud::{DOCTYPE, Html, html};

use crate::icons::{Icon, icon, logo};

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
