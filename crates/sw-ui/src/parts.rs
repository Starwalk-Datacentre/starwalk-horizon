//! The small parts that pages are made of.

use maud::{Html, html};

use crate::icons::{Icon, icon, icon_sm};

/// What a colour says. Colour is for state only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Mute,
    Ok,
    Warn,
    Bad,
    Info,
}

impl Tone {
    const fn pill(self) -> &'static str {
        match self {
            Tone::Mute | Tone::Info => "pill",
            Tone::Ok => "pill pill-ok",
            Tone::Warn => "pill pill-warn",
            Tone::Bad => "pill pill-bad",
        }
    }

    const fn banner(self) -> &'static str {
        match self {
            Tone::Mute => "banner",
            Tone::Ok => "banner banner-ok",
            Tone::Warn => "banner banner-warn",
            Tone::Bad => "banner banner-bad",
            Tone::Info => "banner banner-info",
        }
    }
}

#[must_use]
pub fn pill(text: &str, tone: Tone) -> Html {
    html! { span class=(tone.pill()) { (text) } }
}

/// A pill with a dot, for a state.
#[must_use]
pub fn dot_pill(text: &str, tone: Tone) -> Html {
    html! { span class=(tone.pill()) { i {} (text) } }
}

/// A banner with its icon, for what went wrong or what to know.
#[must_use]
pub fn banner(tone: Tone, title: &str, text: &str) -> Html {
    let which = match tone {
        Tone::Bad => Icon::Cross,
        Tone::Warn => Icon::Warn,
        Tone::Ok => Icon::Check,
        Tone::Info | Tone::Mute => Icon::Shield,
    };
    html! {
        div class=(tone.banner()) role="status" {
            (icon(which))
            div {
                b { (title) }
                @if !text.is_empty() { span { (text) } }
            }
        }
    }
}

/// How a button looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Button {
    Primary,
    Second,
    Ghost,
    Danger,
    /// The full width of its card, for the front door.
    Wide,
}

impl Button {
    const fn class(self) -> &'static str {
        match self {
            Button::Primary => "btn btn-pri",
            Button::Second => "btn",
            Button::Ghost => "btn btn-ghost",
            Button::Danger => "btn btn-danger",
            Button::Wide => "btn btn-pri btn-wide",
        }
    }
}

/// A button that sends its form.
#[must_use]
pub fn submit(label: &str, look: Button) -> Html {
    html! { button type="submit" class=(look.class()) { (label) } }
}

/// A button that sends its form with a name and a value.
#[must_use]
pub fn button(label: &str, look: Button, name: &str, value: &str) -> Html {
    html! { button type="submit" class=(look.class()) name=(name) value=(value) { (label) } }
}

/// A link drawn as a button.
#[must_use]
pub fn link(label: &str, href: &str, look: Button) -> Html {
    html! { a class=(look.class()) href=(href) { (label) } }
}

/// One field of a form.
#[derive(Clone, Copy, Debug, Default)]
pub struct Field<'a> {
    pub name: &'a str,
    pub label: &'a str,
    pub kind: &'a str,
    pub value: &'a str,
    pub hint: &'a str,
    pub error: &'a str,
    pub mono: bool,
    pub readonly: bool,
    pub autofocus: bool,
    pub autocomplete: &'a str,
}

/// A labelled input. A password's value is never put back into the page.
#[must_use]
pub fn field(f: &Field<'_>) -> Html {
    let kind = if f.kind.is_empty() { "text" } else { f.kind };
    let value = if kind == "password" { "" } else { f.value };
    let mut class = String::from("input");
    if f.mono {
        class.push_str(" input-mono");
    }
    if !f.error.is_empty() {
        class.push_str(" input-bad");
    }
    let autocomplete = if f.autocomplete.is_empty() {
        "off"
    } else {
        f.autocomplete
    };
    html! {
        div class="field" {
            label for=(f.name) { (f.label) }
            input class=(class) id=(f.name) name=(f.name) type=(kind) value=(value)
                autocomplete=(autocomplete) readonly[f.readonly] autofocus[f.autofocus];
            @if !f.error.is_empty() { span class="error" { (f.error) } }
            @if !f.hint.is_empty() { span class="hint" { (f.hint) } }
        }
    }
}

/// A card with an optional title and icon.
#[must_use]
pub fn card(
    title: &str,
    sub: &str,
    which: Option<Icon>,
    right: Html,
    class: &str,
    body: Html,
) -> Html {
    html! {
        section class=(format!("card {class}")) {
            @if !title.is_empty() {
                div class="card-head" {
                    @if let Some(which) = which { span class="tile" { (icon(which)) } }
                    div { h2 { (title) } @if !sub.is_empty() { div class="card-sub" { (sub) } } }
                    div class="card-right" { (right) }
                }
            }
            (body)
        }
    }
}

/// A card whose body reaches its edges, for tables.
#[must_use]
pub fn card_flush(title: &str, sub: &str, which: Icon, body: Html) -> Html {
    html! {
        section class="card card-flush" {
            div class="card-head" {
                span class="tile" { (icon(which)) }
                div { h2 { (title) } @if !sub.is_empty() { div class="card-sub" { (sub) } } }
            }
            (body)
        }
    }
}

/// A table. The first cell of a row is its header. On a phone each row is a card and each cell names its column.
#[must_use]
pub fn table(columns: &[&str], rows: &[Vec<Html>]) -> Html {
    html! {
        div class="table-wrap" {
            table {
                thead { tr { @for column in columns { th scope="col" { (column) } } } }
                tbody {
                    @for row in rows {
                        tr {
                            @for (at, cell) in row.iter().enumerate() {
                                @if at == 0 {
                                    th scope="row" { (cell) }
                                } @else {
                                    td data-label=(columns.get(at).copied().unwrap_or("")) { (cell) }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Keys and values, one a line.
#[must_use]
pub fn kv(rows: &[(&str, Html)]) -> Html {
    html! {
        div {
            @for (key, value) in rows {
                div class="kv" { span { (key) } span { (value) } }
            }
        }
    }
}

/// A command to run, selected whole with one click.
#[must_use]
pub fn cmd(command: &str) -> Html {
    html! { code class="cmd all" { b { "$" } (command) (icon_sm(Icon::Copy)) } }
}

/// A value shown once, such as a passphrase, selected whole with one click.
#[must_use]
pub fn secret(label: &str, value: &str, sub: &str) -> Html {
    html! {
        div class="field" {
            span class="label" { (label) }
            code class="secret all" { (value) }
            @if !sub.is_empty() { span class="hint" { (sub) } }
        }
    }
}

/// The steps of something, each done, the current one, or to come.
#[must_use]
pub fn rail(steps: &[(&str, &str, &str, &str)]) -> Html {
    html! {
        ol class="rail" {
            @for (at, (state, title, text, when)) in steps.iter().enumerate() {
                li class=(*state) {
                    span class="mark" {
                        @if *state == "done" { (icon_sm(Icon::Check)) } @else { (at + 1) }
                    }
                    div { b { (title) } small { (text) } }
                    @if !when.is_empty() { span class="when" { (when) } }
                }
            }
        }
    }
}

/// The title of a page, and what it is for.
#[must_use]
pub fn page_head(over: &str, title: &str, sub: &str, actions: Html) -> Html {
    html! {
        div class="page-head" {
            div {
                @if !over.is_empty() { div class="over" { (over) } }
                h1 { (title) }
                @if !sub.is_empty() { div class="page-sub" { (sub) } }
            }
            div class="actions" { (actions) }
        }
    }
}

/// Tabs that are pages: a label, its address, and whether it is this one.
#[must_use]
pub fn tabs(items: &[(&str, &str, bool)]) -> Html {
    html! {
        nav class="tabs" {
            @for (label, href, current) in items {
                a href=(href) aria-current=[current.then_some("page")] { (label) }
            }
        }
    }
}

/// An error page's card: the status, the code of the answer, and fixed words.
#[must_use]
pub fn error_card(status: u16, code: &str, title: &str, text: &str, actions: Html) -> Html {
    html! {
        section class="card stack-sm grow-1" {
            div class="actions" { span class="chip" { (status) } span class="chip" { (code) } }
            h2 { (title) }
            p class="mut" { (text) }
            div class="actions" { (actions) }
        }
    }
}

/// The large form of an error, for a page that is not there.
#[must_use]
pub fn error_big(status: u16, code: &str, title: &str, text: &str, actions: Html) -> Html {
    html! {
        section class="big" {
            div class="actions" { span class="chip" { (status) } span class="chip" { (code) } }
            h1 { (title) }
            p { (text) }
            div class="actions" { (actions) }
        }
    }
}

/// The access package drawn as a pass with a tear line: the person on the left, the file on the right.
#[must_use]
pub fn access_pass(name: &str, detail: &str, facts: &[(&str, &str)], body: Html) -> Html {
    html! {
        div class="pass" {
            div class="pass-left" {
                span class="brand" { (crate::logo()) "ACCESS PASS" }
                div { div class="name wrap" { (name) } div class="mut" { (detail) } }
                div class="facts" {
                    @for (label, value) in facts {
                        div { small { (label) } span class="wrap" { (value) } }
                    }
                }
            }
            div class="pass-right" { (body) }
        }
    }
}

/// How the package is imported on each system.
#[must_use]
pub fn import_systems() -> Html {
    let steps: [(&str, [&str; 3]); 3] = [
        (
            "macOS",
            [
                "Open Keychain Access and choose login. iCloud refuses the file.",
                "File, Import Items. Pick the file and enter the passphrase.",
                "Open the access CA root and set it to Always Trust.",
            ],
        ),
        (
            "Windows",
            [
                "Double click the file.",
                "Choose Current User and enter the passphrase.",
                "Put the root in Trusted Root Certification Authorities.",
            ],
        ),
        (
            "Linux and Firefox",
            [
                "Open Settings, then Privacy and Security, then View Certificates.",
                "Import the file under Your Certificates and the root under Authorities.",
                "Restart the browser.",
            ],
        ),
    ];
    html! {
        div class="systems" {
            @for (name, lines) in steps {
                div { b { (name) } ol { @for line in lines { li { (line) } } } }
            }
        }
    }
}
