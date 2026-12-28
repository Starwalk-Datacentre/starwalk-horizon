//! The frame of the pages, and the parts that several of them have (docs/ui-plan.md sections 5 and 7).
//! The old frame stays beside it until the last old page is replaced.

use maud::{DOCTYPE, Html, html};

use crate::assets::stylesheet;
use crate::icons::{Icon, dome, icon};
use crate::library::Picture;
use crate::press::{Act, Form};

/// How something is: a shape, a colour and a word (docs/ui-plan.md section 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sign {
    Good,
    /// Something is being done with it.
    Busy,
    /// Stopped, or done.
    Off,
    /// It runs, and its check fails.
    Ill,
    Bad,
    /// Locked, or something to look at.
    Warn,
    /// Nobody knows.
    Unknown,
}

impl Sign {
    #[must_use]
    pub const fn class(self) -> &'static str {
        match self {
            Sign::Good => "ok",
            Sign::Busy => "busy",
            Sign::Off => "off",
            Sign::Ill => "ill",
            Sign::Bad => "bad",
            Sign::Warn => "warn",
            Sign::Unknown => "lost",
        }
    }
}

/// A state in a list.
#[must_use]
pub fn state(sign: Sign, word: &str) -> Html {
    html! { span class=(format!("st {}", sign.class())) { i {} (word) } }
}

/// The state beside a page's title.
#[must_use]
pub fn state_pill(sign: Sign, words: &str) -> Html {
    html! { span class=(format!("st pill {}", sign.class())) { i {} (words) } }
}

/// The number of a state under the title of a page.
#[must_use]
pub fn count(sign: Option<Sign>, number: usize, word: &str, to: &str) -> Html {
    html! {
        a href=(to) {
            @if let Some(sign) = sign { i class=(format!("dot {}", sign.class())) {} }
            span { b { (number) } " " (word) }
        }
    }
}

/// A number with a comma after every three digits.
#[must_use]
pub fn grouped(number: u64) -> String {
    let digits = number.to_string();
    let mut out = String::new();
    for (at, digit) in digits.chars().enumerate() {
        if at > 0 && (digits.len() - at).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Two letters for a name: of its first two words, or the first two of one word.
pub(crate) fn letters(name: &str) -> String {
    let mut words = name.split('-').filter(|w| !w.is_empty());
    let first = words.next().unwrap_or(name);
    let mut out: String = first.chars().take(1).collect::<String>().to_uppercase();
    match words.next().and_then(|w| w.chars().next()) {
        Some(second) => out.extend(second.to_uppercase()),
        None => out.extend(first.chars().nth(1)),
    }
    out
}

/// The tile of an app or a server. Its name stands beside it, so it says nothing to a screen reader. `pale` takes the
/// colour away: it does not run, or nobody knows.
#[must_use]
pub fn picture(which: &Picture, big: bool, pale: bool) -> Html {
    html! { span class={ "ai" @if big { " big" } @if pale { " pale" } } aria-hidden="true" { (which.draw()) } }
}

/// The same beside the title of its page, as the way to another icon. `mark` is the tile.
#[must_use]
pub fn change(mark: Html, to: &str) -> Html {
    html! { a class="change" href=(to) aria-label="Change icon" { (mark) i { (icon(Icon::Pencil)) } } }
}

/// An icon that can be taken: a button in a form, with its library and its name as the value of `icon`.
#[must_use]
pub fn pick(which: &Picture, now: bool) -> Html {
    html! {
        button type="submit" name="icon" value=(format!("{}:{}", which.library().as_str(), which.name())) title=(which.full_title()) aria-pressed=(if now { "true" } else { "false" }) {
            (picture(which, false, false)) small { (which.title()) }
        }
    }
}

/// A tile with one of our icons.
#[must_use]
pub fn tile(which: Icon, big: bool) -> Html {
    html! { span class=(if big { "ai big" } else { "ai" }) aria-hidden="true" { (icon(which)) } }
}

/// The round sign of a person.
#[must_use]
pub fn face(name: &str) -> Html {
    html! { span class="face" aria-hidden="true" { (letters(name)) } }
}

/// The same, beside the title of their page.
#[must_use]
pub fn face_big(name: &str) -> Html {
    html! { span class="face big" aria-hidden="true" { (letters(name)) } }
}

/// The round sign of what no person did.
#[must_use]
pub fn face_of(which: Icon) -> Html {
    html! { span class="face" aria-hidden="true" { (icon(which)) } }
}

/// Something that needs somebody, on the overview and behind the bell.
#[derive(Debug)]
pub struct Need {
    /// Red, and not yellow.
    pub bad: bool,
    pub tag: &'static str,
    pub mark: Html,
    pub title: String,
    /// What is the case and what follows from it, in one sentence.
    pub what: String,
    /// What else is known about it, below the sentence, or nothing.
    pub more: Html,
    /// Since when, in words, or nothing.
    pub since: String,
    pub to: String,
    pub acts: Html,
}

/// The whole list.
#[must_use]
pub fn needs(list: &[Need]) -> Html {
    html! {
        ul class="needs" {
            @for need in list {
                li class=(if need.bad { "need bad" } else { "need warn" }) {
                    (need.mark)
                    div class="what" {
                        div { a href=(need.to) { (need.title) } span class="tag" { (need.tag) } }
                        p { (need.what) }
                        (need.more)
                    }
                    time { (need.since) }
                    div class="acts" { (need.acts) }
                }
            }
        }
    }
}

/// An entry of the menu.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub key: &'static str,
    pub icon: Icon,
    pub label: &'static str,
    pub href: &'static str,
    /// How many there are, when the menu says it.
    pub number: Option<usize>,
    /// It stands under "Manage", and on a phone under "More".
    pub manage: bool,
}

/// Who is signed in.
#[derive(Clone, Debug)]
pub struct Account<'a> {
    pub name: &'a str,
    pub role: &'a str,
    /// How long their access lasts, in words.
    pub access: &'a str,
}

/// The result of the last press.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub good: bool,
    pub words: String,
    /// The page before this one said it already, so it does not light up again.
    pub again: bool,
}

/// What the top bar has of the search. The pages look again by themselves, which would take away what is being typed.
/// So the field is on the page of the search alone, which never does, and every other page has a link in its place.
#[derive(Clone, Copy, Debug)]
pub struct Search<'a> {
    /// What it finds, for this role.
    pub say: &'a str,
    pub typed: Option<Typed<'a>>,
}

#[derive(Clone, Copy, Debug)]
pub struct Typed<'a> {
    pub text: &'a str,
    /// The names that the browser suggests.
    pub names: &'a [String],
    pub focus: bool,
}

/// Another app or server, to go to from the page of one.
#[derive(Clone, Debug)]
pub struct Choice {
    pub mark: Html,
    pub name: String,
    pub under: String,
    pub state: Html,
    pub to: String,
    /// It is the one of this page.
    pub here: bool,
}

/// What opens at the last word of the way to a page.
#[derive(Clone, Debug)]
pub struct Switch {
    /// `Switch app`.
    pub say: &'static str,
    pub list: Vec<Choice>,
    /// The page with all of them, when the list is not whole.
    pub all: Option<(&'static str, &'static str)>,
}

/// Where a page goes by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next<'a> {
    /// The same page again, after these seconds.
    Again(u32),
    /// On to this address, at once. An answer to a form cannot lead out of Horizon by itself, because a page here may
    /// send its forms only to Horizon.
    To(&'a str),
}

impl Next<'_> {
    fn content(self) -> String {
        match self {
            Next::Again(seconds) => seconds.to_string(),
            Next::To(address) => format!("0;url={address}"),
        }
    }
}

/// A page.
#[derive(Debug)]
pub struct Frame<'a> {
    pub title: &'a str,
    pub org: &'a str,
    /// The key of the entry that is this page.
    pub active: &'a str,
    pub menu: &'a [Entry],
    /// The way to this page. The last one is the page itself.
    pub crumbs: &'a [(&'a str, &'a str)],
    pub switch: Option<&'a Switch>,
    pub search: Search<'a>,
    pub account: &'a Account<'a>,
    /// For each server, whether it is online.
    pub servers: &'a [bool],
    pub needs: &'a [Need],
    pub csrf: &'a str,
    pub told: Option<&'a Told>,
    /// Where the page goes by itself. Never on a page where something is typed.
    pub next: Option<Next<'a>>,
    /// The end of the page comes later, because it is kept open. So nothing that matters stands after the body.
    pub open: bool,
    /// Horizon and its only server share one machine, and every page says so (docs/design.md 14.5).
    pub single: bool,
}

/// `1 server`, `3 servers`.
#[must_use]
pub fn many(number: usize, word: &str) -> String {
    format!("{number} {word}{}", if number == 1 { "" } else { "s" })
}

fn single() -> Html {
    html! {
        p class="single" { "Single machine mode: Horizon and your apps share this server. This is for trying it out and for small setups. For production, use another server." }
    }
}

impl Frame<'_> {
    fn bad(&self) -> bool {
        self.needs.iter().any(|need| need.bad)
    }

    fn entry(&self, entry: &Entry) -> Html {
        let open = self.needs.len();
        html! {
            a href=(entry.href) aria-current=[(entry.key == self.active).then_some("page")] title=(entry.label) {
                (icon(entry.icon)) span { (entry.label) }
                @if entry.key == "overview" && open > 0 {
                    b class=(if self.bad() { "n bad" } else { "n" }) { (open) span class="hid" { " need attention" } }
                } @else if let Some(number) = entry.number {
                    i class="n" { (number) }
                }
            }
        }
    }

    fn beat(&self) -> Html {
        let (all, online) = (
            self.servers.len(),
            self.servers.iter().filter(|on| **on).count(),
        );
        let width = (all * 4).saturating_sub(2);
        let words = if online == all {
            format!("{} online", many(all, "server"))
        } else {
            format!("{online} of {} online", many(all, "server"))
        };
        html! {
            @if all > 0 {
                a class=(if online == all { "beat" } else { "beat bad" }) href="/servers" title=(words) {
                    // More than these would be wider than the menu.
                    @if all <= 40 {
                        svg viewBox=(format!("0 0 {width} 10")) width=(width) height="10" aria-hidden="true" {
                            @for (at, on) in self.servers.iter().enumerate() {
                                path class=[(!on).then_some("lost")] d=(format!("M{} 0v10", at * 4 + 1)) {}
                            }
                        }
                    }
                    span { (words) }
                }
            }
        }
    }

    fn sign_out(&self) -> Html {
        html! {
            form class="one" method="post" action="/sign-out" {
                input type="hidden" name="csrf" value=(self.csrf);
                button type="submit" class="it" { (icon(Icon::Out)) (Act::SignOut.word()) }
            }
        }
    }

    fn side(&self) -> Html {
        let account = self.account;
        html! {
            aside class="menu" {
                a class="brand" href="/" aria-label=(format!("Horizon, {}", self.org)) {
                    (dome()) b { "Horizon" } small { (self.org) }
                }
                nav aria-label="Main" {
                    @for entry in self.menu.iter().filter(|e| !e.manage) { (self.entry(entry)) }
                    // An Operator and a Viewer have nothing there.
                    @if self.menu.iter().any(|e| e.manage) { h2 { "Manage" } }
                    @for entry in self.menu.iter().filter(|e| e.manage) { (self.entry(entry)) }
                }
                div class="foot" {
                    (self.beat())
                    button type="button" class="me" popovertarget="p-me" aria-label="Your account" {
                        (face(account.name))
                        span { b { (account.name) } small { (account.role) } }
                        (icon(Icon::UpDown))
                    }
                }
            }
            div popover id="p-me" class="pop up" {
                div class="pop-head" { b { (account.name) } small { (account.role) ", " (account.access) } }
                a class="it" href=(format!("/users/{}", account.name)) { (icon(Icon::Key)) "Security keys and access" }
                hr;
                (self.sign_out())
            }
        }
    }

    fn way(&self) -> Html {
        let switch = self
            .switch
            .filter(|switch| switch.list.iter().any(|choice| !choice.here));
        html! {
            nav class="crumbs" aria-label="Breadcrumb" {
                @for (at, (word, to)) in self.crumbs.iter().enumerate() {
                    @if at > 0 { i { "/" } }
                    @if at + 1 < self.crumbs.len() {
                        a href=(to) { (word) }
                    } @else if let Some(switch) = switch {
                        button type="button" class="crumb" popovertarget="p-switch" aria-label=(format!("{word}: {}", switch.say)) { b { (word) } (icon(Icon::UpDown)) }
                    } @else {
                        b { (word) }
                    }
                }
            }
            @if let Some(switch) = switch {
                div popover id="p-switch" class="pop switch" {
                    @for choice in &switch.list {
                        a class="it" href=(choice.to) aria-current=[choice.here.then_some("page")] {
                            (choice.mark)
                            span { (choice.name) @if !choice.under.is_empty() { small { (choice.under) } } }
                            (choice.state)
                        }
                    }
                    @if let Some((word, to)) = switch.all { hr; a class="it" href=(to) { (word) } }
                }
            }
        }
    }

    fn search(&self) -> Html {
        let say = self.search.say;
        html! {
            @if let Some(typed) = self.search.typed {
                form class="find top" role="search" action="/search" {
                    (icon(Icon::Search))
                    input type="search" name="q" value=(typed.text) placeholder=(say) aria-label="Search" maxlength="60" autocomplete="off" autocapitalize="none" spellcheck="false" list="names" autofocus[typed.focus];
                    datalist id="names" { @for name in typed.names { option value=(name) {} } }
                }
            } @else {
                a class="find top" href="/search" aria-label="Search" { (icon(Icon::Search)) span { (say) } }
            }
        }
    }

    fn bell(&self) -> Html {
        let open = self.needs.len();
        html! {
            button type="button" class="ib bell" popovertarget="p-needs" aria-label=(format!("Needs attention: {open}")) {
                (icon(Icon::Bell))
                @if open > 0 { b class=[self.bad().then_some("bad")] { (open) } }
            }
            div popover id="p-needs" class="pop" {
                @if open == 0 {
                    div class="pop-head" { b { "No open issues" } }
                } @else {
                    div class="pop-head" { b { "Needs attention" } }
                    ul class="short" {
                        @for need in self.needs {
                            li { a href=(need.to) {
                                (need.mark)
                                span { b { (need.title) } small { (need.tag) @if !need.since.is_empty() { ", " (need.since) } } }
                            } }
                        }
                    }
                }
            }
        }
    }

    /// The menu of a phone, at the lower edge.
    fn thumbs(&self) -> Html {
        let open = self.needs.len();
        let more = self.menu.iter().any(|e| e.manage && e.key == self.active);
        html! {
            nav class="thumbs" aria-label="Main, phone" {
                @for entry in self.menu.iter().filter(|e| !e.manage) {
                    a href=(entry.href) aria-current=[(entry.key == self.active).then_some("page")] {
                        (icon(entry.icon)) span { (entry.label) }
                        @if entry.key == "overview" && open > 0 { b class=[self.bad().then_some("bad")] { (open) } }
                    }
                }
                button type="button" popovertarget="p-more" aria-current=[more.then_some("true")] { (icon(Icon::More)) span { "More" } }
            }
            div popover id="p-more" class="pop thumbs-pop" {
                div class="pop-head" { b { (self.account.name) } small { (self.account.role) ", " (self.account.access) } }
                @for entry in self.menu.iter().filter(|e| e.manage) {
                    a class="it" href=(entry.href) { (icon(entry.icon)) (entry.label) }
                }
                a class="it" href=(format!("/users/{}", self.account.name)) { (icon(Icon::Key)) "Security keys and access" }
                hr;
                (self.sign_out())
            }
        }
    }

    /// The whole page.
    #[must_use]
    pub fn draw(&self, body: Html) -> Html {
        html! {
            (DOCTYPE)
            html lang="en" {
                head {
                    meta charset="utf-8";
                    meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover";
                    @if let Some(next) = self.next { meta http-equiv="refresh" content=(next.content()); }
                    title { (self.title) " · Horizon" }
                    link rel="stylesheet" href=(stylesheet());
                }
                body {
                    a class="skip" href="#main" { "Skip to content" }
                    // Before the page and not after it, so that a phone has it while the page is kept open.
                    (self.thumbs())
                    div class="shell" {
                        (self.side())
                        div class="side" {
                            header class="bar" {
                                (self.way())
                                (self.search())
                                (self.bell())
                            }
                            main id="main" tabindex="-1" class=[self.open.then_some("open")] {
                                @if let Some(told) = self.told {
                                    p class=(format!("told{}{}", if told.good { "" } else { " bad" }, if told.again { " still" } else { "" })) role="status" {
                                        (icon(if told.good { Icon::Check } else { Icon::Warn })) span { (told.words) }
                                    }
                                }
                                @if self.single && self.open { (single()) }
                                (body)
                                @if self.single && !self.open { (single()) }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The title of a page with one line of facts, and what one can do here.
#[must_use]
pub fn head(title: &str, facts: Html, acts: Html) -> Html {
    html! {
        header class="head" {
            div { h1 { (title) } p { (facts) } }
            div class="acts" { (acts) }
        }
    }
}

/// The head of the page of one app or one server.
#[must_use]
pub fn thing(mark: Html, name: &str, pill: Html, facts: Html, acts: Html) -> Html {
    html! {
        header class="head thing" {
            div { (mark) div { h1 { (name) } (pill) p { (facts) } } }
            div class="acts" { (acts) }
        }
    }
}

/// A part of a page.
#[must_use]
pub fn block(title: &str, right: Html, inner: Html) -> Html {
    html! {
        section class="block" {
            header { h2 { (title) } div class="right" { (right) } }
            (inner)
        }
    }
}

/// One of the things that a search found: what it is, a line below its name, and how it is.
#[must_use]
pub fn found(mark: Html, name: &str, under: &str, right: Html, to: &str, first: bool) -> Html {
    html! {
        a class="res" href=(to) autofocus[first] {
            (mark) span { b { (name) } @if !under.is_empty() { small { (under) } } } (right)
        }
    }
}

#[must_use]
pub fn view_all(to: &str, of: &str) -> Html {
    html! { a class="more" href=(to) { "View all" span class="hid" { " " (of) } } }
}

/// The tabs of an app or a server: the word, the address and whether it is this one.
#[must_use]
pub fn tabs(list: &[(&str, &str, bool)]) -> Html {
    html! {
        nav class="tabs" aria-label="Sections" {
            @for (word, to, here) in list { a href=(to) aria-current=[here.then_some("page")] { (word) } }
        }
    }
}

/// One of several views of the same thing: the word, how many, the address and whether it is this one.
#[must_use]
pub fn choose(say: &str, list: &[(&str, Option<usize>, String, bool)]) -> Html {
    html! {
        nav class="seg" aria-label=(say) {
            @for (word, number, to, here) in list {
                a href=(to) aria-current=[here.then_some("true")] { (word) @if let Some(number) = number { span { (grouped(u64::try_from(*number).unwrap_or(u64::MAX))) } } }
            }
        }
    }
}

/// How serious a note is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weight {
    Plain,
    Warn,
    Bad,
}

/// What is the case, and what to do about it.
#[must_use]
pub fn note(weight: Weight, title: &str, body: Html, acts: Html) -> Html {
    let class = match weight {
        Weight::Plain => "note",
        Weight::Warn => "note warn",
        Weight::Bad => "note bad",
    };
    html! {
        section class=(class) {
            div { h2 { (title) } (body) }
            div class="acts" { (acts) }
        }
    }
}

/// Names and values.
#[must_use]
pub fn facts(list: &[(&str, Html)]) -> Html {
    html! { dl class="facts" { @for (name, value) in list { div { dt { (name) } dd { (value) } } } } }
}

/// A command to copy. One click selects all of it, because a page without a script cannot reach the clipboard.
#[must_use]
pub fn command(line: &str) -> Html {
    html! { code class="cmd" title="Click to select" { (line) } }
}

/// A page or a list with nothing in it, and what to do.
#[must_use]
pub fn empty(title: &str, body: Html) -> Html {
    html! { div class="empty" { b { (title) } (body) } }
}

/// A field to type into, with what is wrong with it.
#[must_use]
pub fn typed(label: Html, name: &str, holds: &str, wrong: &str) -> Html {
    field(label, name, holds, "", true, wrong)
}

/// The same with a line about what goes in.
#[must_use]
pub fn field(label: Html, name: &str, holds: &str, hint: &str, needed: bool, wrong: &str) -> Html {
    html! {
        label class="field" {
            span { (label) }
            input name=(name) value=(holds) autocomplete="off" autocapitalize="none" spellcheck="false" required[needed]
                aria-invalid=[(!wrong.is_empty()).then_some("true")];
            @if !wrong.is_empty() { span class="err" role="alert" { (wrong) } }
            @else if !hint.is_empty() { small { (hint) } }
        }
    }
}

/// One of a few: for each the value that is sent, its word, what it means, and whether it is chosen.
#[must_use]
pub fn choose_one(label: &str, name: &str, list: &[(&str, &str, &str, bool)]) -> Html {
    html! {
        fieldset class="opts" {
            legend { (label) }
            @for (value, word, what, chosen) in list {
                label { input type="radio" name=(name) value=(value) checked[*chosen]; span { (word) small { (what) } } }
            }
        }
    }
}

/// What somebody is given, once: what it is, the thing itself, and a button. One click selects it.
#[must_use]
pub fn handed(rows: &[(&str, Html, Option<Html>)]) -> Html {
    html! {
        dl class="give" {
            @for (word, thing, button) in rows {
                div { dt { (word) } dd { (thing) } @if let Some(button) = button { (button) } }
            }
        }
    }
}

/// The hidden fields of a form of a page.
#[must_use]
pub fn hidden(form: &Form<'_>) -> Html {
    html! {
        input type="hidden" name="csrf" value=(form.csrf);
        input type="hidden" name="back" value=(form.back);
    }
}

/// How a certificate file is imported, on each system.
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

#[cfg(test)]
mod tests {
    use super::{letters, many};

    #[test]
    fn a_name_has_two_letters() {
        for (name, two) in [
            ("shop", "Sh"),
            ("app-db", "AD"),
            ("x", "X"),
            ("1-2", "12"),
            ("", ""),
        ] {
            assert_eq!(letters(name), two, "{name}");
        }
        assert_eq!(many(1, "app"), "1 app");
        assert_eq!(many(0, "app"), "0 apps");
    }
}
