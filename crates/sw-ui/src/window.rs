//! The pages in StarWalk's window on a person's computer (contracts C8 4.1 and C10 3.4). `sw` makes them, and the window
//! only draws them. They have no script and load nothing but the files of [`crate::window_asset`], which the window has
//! in itself.
//!
//! A page with a form has a number, and its form is sent to the address with that number. So a press on a page that is
//! gone does nothing.

use maud::{DOCTYPE, Html, html};

use crate::icons::{Icon, icon};

/// The rules for each page of the window (C10 3.4).
pub const POLICY: &str = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'";

/// The command that brings `sw` and the window to the same release (C9 4.1).
pub const INSTALL: &str = "curl -fsSL https://gethorizon.starwalk.tech | sh -s -- sw";

fn page(title: &str, body: Html) -> String {
    let whole = html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) }
                link rel="stylesheet" href="/window.css";
            }
            body { (body) }
        }
    };
    whole.into_string()
}

/// A form that is sent as what was on page `number`.
fn form(number: u32, body: Html) -> Html {
    html! { form method="post" action={ "/" (number) } autocomplete="off" { (body) } }
}

fn button(what: &str, word: &str, main: bool) -> Html {
    html! { button type="submit" name="do" value=(what) class=(if main { "btn main" } else { "btn" }) { (word) } }
}

fn trouble(words: Option<&str>) -> Html {
    html! { @if let Some(words) = words { p class="say" role="alert" { (words) } } }
}

/// While something takes its time. It shows only when that is longer than a moment.
#[must_use]
pub fn waits(words: &str) -> String {
    page(
        words,
        html! { main class="soon" { h1 role="status" { (words) } } },
    )
}

/// One field that is not shown as it is typed: the passphrase of the package, or what the security key asks for.
#[must_use]
pub fn secret(
    number: u32,
    title: &str,
    says: &str,
    label: &str,
    word: &str,
    wrong: Option<&str>,
) -> String {
    let body = html! {
        main {
            h1 { (title) }
            p { (says) }
            (trouble(wrong))
            label class="field" { span { (label) } input type="password" name="secret" required autofocus maxlength="512" autocomplete="off"; }
        }
        footer { div {} (button("answer", word, true)) }
    };
    page(title, form(number, body))
}

/// Asks for what a server prints about its key, so that `sw` can compare it with the one that Horizon has (C6 9).
///
/// Return in a field presses the first button of its form. So the button that leaves has a form of its own.
#[must_use]
pub fn compare(number: u32, node: &str, command: &str, wrong: Option<&str>) -> String {
    let title = format!("Check the key of {node}");
    let body = html! {
        main {
            h1 { (title) }
            p { "This is needed once for each server. From then on this computer knows by itself whether something really comes from " (node) ", and does not have to believe Horizon." }
            (trouble(wrong))
            div class="field" { span { "1. Run this on " (node) } code class="cmd" { (command) } }
            label class="field" { span { "2. Paste here what it prints" } input type="text" name="key" required autofocus maxlength="2048" autocomplete="off" spellcheck="false" placeholder="256 SHA256:\u{2026}"; }
        }
        footer {
            div {}
            button type="submit" name="do" value="close" class="btn" form="leave" { "Not now" }
            (button("compare", "Compare", true))
        }
    };
    let leave = html! { form id="leave" method="post" action={ "/" (number) } {} };
    page(&title, html! { (form(number, body)) (leave) })
}

/// A sentence about what an approval does or allows.
#[derive(Clone, Debug)]
pub struct Sentence {
    /// The sentence.
    pub text: String,
    /// More about it, in smaller letters.
    pub note: Option<String>,
    /// Whether a person should stop at it.
    pub care: bool,
}

/// What is new, beside what holds now.
#[derive(Clone, Debug)]
pub struct Row {
    /// What it is.
    pub what: String,
    /// What holds now. Nothing when it was not there.
    pub before: Option<String>,
    /// What will hold. Nothing when it is gone.
    pub after: Option<String>,
}

/// A document in full, as it is signed, and what it says. The sentences and the values are ASCII, and any other character
/// in them stands in its written form (C1 3.4.1).
#[derive(Clone, Debug, Default)]
pub struct Document {
    /// What it is.
    pub title: String,
    /// Its SHA-256 in hex.
    pub digest: String,
    /// Its text.
    pub text: String,
    /// Why, in the words of the person who asks.
    pub reason: Option<String>,
    /// What is new, for a change.
    pub changes: Vec<Row>,
    /// What it does, and everything that gives power.
    pub sentences: Vec<Sentence>,
    /// What the person's file says and the app does not get.
    pub left_out: Vec<String>,
}

/// Something that a person can still choose before the signature. Each press shows the request anew.
#[derive(Clone, Debug)]
pub struct Choice {
    /// What it is about.
    pub label: &'static str,
    /// Each way: what its button sends, its word, and whether it is chosen.
    pub ways: Vec<(String, String, bool)>,
}

/// What an approval takes away. The button that approves it is red then.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Removes {
    /// Nothing.
    #[default]
    Nothing,
    /// An app. What it wrote stays.
    App,
    /// Something that nobody can bring back.
    Data,
}

impl Removes {
    const fn word(self) -> &'static str {
        match self {
            Removes::Nothing => "Approve",
            Removes::App => "Remove app",
            Removes::Data => "Delete app and data",
        }
    }

    const fn touch(self) -> &'static str {
        match self {
            Removes::Nothing => "Touch your security key to approve",
            Removes::App => "Touch your security key to remove the app",
            Removes::Data => "Touch your security key to delete the app and its data",
        }
    }

    const fn class(self) -> Option<&'static str> {
        match self {
            Removes::Nothing => None,
            Removes::App => Some("bad"),
            Removes::Data => Some("bad wipes"),
        }
    }
}

/// What a person is asked to approve.
#[derive(Clone, Debug)]
pub struct Request {
    /// Who asks.
    pub title: String,
    /// What it does, in a sentence.
    pub says: String,
    /// What is still to choose.
    pub choices: Vec<Choice>,
    /// What a person has to know that is in none of the documents.
    pub notes: Vec<Sentence>,
    /// Facts beside it, each with its name.
    pub facts: Vec<(&'static str, String)>,
    /// Each approval, and the list when one signature is for all of them.
    pub documents: Vec<Document>,
    /// The name of the person who is about to sign.
    pub signer: String,
    /// What it takes away.
    pub removes: Removes,
}

/// What stands at the bottom edge of a request.
#[derive(Clone, Copy, Debug)]
pub enum Foot<'a> {
    /// The button that begins the signature, on the page of this number, and why it did not work the last time.
    Approve(u32, Option<&'a str>),
    /// The key waits to be touched.
    Touch,
}

/// The digest as Horizon's page shows it, so that a person can compare the two (C2 7).
fn short(digest: &str) -> String {
    let start = digest.get(..6).unwrap_or(digest);
    let end = digest
        .get(digest.len().saturating_sub(4)..)
        .unwrap_or_default();
    format!("{start}\u{2026}{end}")
}

/// A text in its written form, with everything marked that is not a character from `!` to `~` or a space. A letter
/// beyond English is shown as itself, so that a person can read it, and marked, because it can look like another one.
/// Anything else that has no look of its own stays as it is written.
fn marked(written: &str) -> Html {
    let mut parts: Vec<(String, bool)> = Vec::new();
    let mut rest = written;
    while let Some(at) = rest.find('\\') {
        let (plain, special) = rest.split_at(at);
        let end = if special.starts_with("\\u{") {
            special.find('}').map_or(special.len(), |at| at + 1)
        } else {
            2
        };
        let (one, after) = special.split_at_checked(end).unwrap_or((special, ""));
        parts.push((plain.to_owned(), false));
        parts.push((
            letter(one).map_or_else(|| one.to_owned(), String::from),
            true,
        ));
        rest = after;
    }
    parts.push((rest.to_owned(), false));
    html! { @for (part, mark) in &parts { @if *mark { mark { (part) } } @else { (part) } } }
}

/// The letter that `\u{h}` stands for, if it is a letter or a digit.
fn letter(written: &str) -> Option<char> {
    let number = written.strip_prefix("\\u{")?.strip_suffix('}')?;
    let letter = char::from_u32(u32::from_str_radix(number, 16).ok()?)?;
    letter.is_alphanumeric().then_some(letter)
}

fn value(value: Option<&String>, missing: &str) -> Html {
    html! {
        @match value {
            Some(value) => { @for line in value.lines() { span { (marked(line)) } } }
            None => { i { (missing) } }
        }
    }
}

fn sentences(all: &[Sentence]) -> Html {
    html! {
        @if !all.is_empty() {
            ul class="may" {
                @for one in all {
                    li class=[one.care.then_some("care")] {
                        @if one.care { (icon(Icon::Warn)) } @else { i {} }
                        span { @if one.care { b class="hid" { "Careful: " } } (marked(&one.text)) @if let Some(note) = &one.note { small { (marked(note)) } } }
                    }
                }
            }
        }
    }
}

/// While the key waits there is nothing to press, so then only what was chosen stands there.
fn choice(choice: &Choice, open: bool) -> Html {
    html! {
        fieldset class="pick" {
            legend { (choice.label) }
            div {
                @for (word, says, on) in &choice.ways {
                    @if open { button type="submit" name="do" value=(word) aria-pressed=(on) { (says) } }
                    @else if *on { span { (says) } }
                }
            }
        }
    }
}

/// What the approval says, before the document itself.
fn says(document: &Document) -> Html {
    html! {
        @if let Some(reason) = &document.reason { p class="why" { b { "Reason: " } (reason) } }
        @if !document.changes.is_empty() {
            table class="diff" {
                thead { tr { th scope="col" { "What is new" } th scope="col" { "Now" } th scope="col" { "Then" } } }
                tbody {
                    @for row in &document.changes {
                        tr {
                            th scope="row" { (marked(&row.what)) }
                            td { (value(row.before.as_ref(), "none")) }
                            td { (value(row.after.as_ref(), "removed")) }
                        }
                    }
                }
            }
        }
        (sentences(&document.sentences))
        @if !document.left_out.is_empty() {
            div class="out" {
                b { "In the file, and not in this app" }
                ul { @for one in &document.left_out { li { (one) } } }
            }
        }
    }
}

/// A request: what it says, and each document in full behind one press.
#[must_use]
pub fn request(request: &Request, foot: Foot<'_>) -> String {
    let main = html! {
        main {
            h1 { (request.title) }
            p { (request.says) }
            @if let Foot::Approve(_, wrong) = foot { (trouble(wrong)) }
            @for one in &request.choices { (choice(one, matches!(foot, Foot::Approve(..)))) }
            (sentences(&request.notes))
            @for document in &request.documents {
                @if request.documents.len() > 1 { h2 { (document.title) } }
                (says(document))
                details class="doc" {
                    summary { "Signed document" small { (short(&document.digest)) ", " (document.text.lines().count()) " lines" } }
                    small { "sha256:" (document.digest) }
                    pre { @for line in document.text.lines() { span { (line) "\n" } } }
                }
            }
            dl class="facts" {
                @for (name, value) in &request.facts { div { dt { (name) } dd { (value) } } }
            }
        }
    };
    let signs = format!("You sign as {}.", request.signer);
    let removes = request.removes;
    let body = match foot {
        Foot::Approve(number, _) => form(
            number,
            html! {
                (main)
                footer class=[removes.class()] {
                    div { small { (signs) } }
                    (button("close", "Not now", false))
                    (button("approve", removes.word(), true))
                }
            },
        ),
        Foot::Touch => html! {
            (main)
            footer role="status" class=[removes.class()] { span class="tap" { (icon(Icon::Finger)) } div { b { (removes.touch()) } small { (signs) } } }
        },
    };
    page(&request.title, body)
}

/// It is done.
#[must_use]
pub fn done(number: u32, title: &str, says: &str) -> String {
    let body = html! {
        main { h1 { (title) } p { (says) } }
        footer { span class="tap ok" { (icon(Icon::Check)) } div role="status" { b { (title) } } (button("close", "Close", true)) }
    };
    page(title, form(number, body))
}

/// It did not work, or it goes on elsewhere. `command` is one to run in a terminal.
#[must_use]
pub fn stopped(number: u32, title: &str, says: &str, command: Option<&str>) -> String {
    let body = html! {
        main {
            h1 { (title) }
            p role="alert" { (says) }
            @if let Some(command) = command { code class="cmd" { (command) } }
        }
        footer { div {} (button("close", "Close", true)) }
    };
    page(title, form(number, body))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        Choice, Document, Foot, POLICY, Removes, Request, Row, Sentence, compare, done, marked,
        request, secret, stopped, waits,
    };
    use crate::window_asset;

    const HOSTILE: &str = "</pre><script>x</script><img src=\"https://example.com/a\"> & 'x'";

    /// C10 3.4: what comes from elsewhere is text, and a page asks for nothing but the files that the window has.
    #[test]
    fn a_page_holds_no_foreign_html_and_asks_for_its_own_files_only() {
        let asked = Request {
            title: HOSTILE.to_owned(),
            says: HOSTILE.to_owned(),
            choices: vec![Choice {
                label: "Environment",
                ways: vec![(HOSTILE.to_owned(), HOSTILE.to_owned(), true)],
            }],
            notes: vec![Sentence {
                text: HOSTILE.to_owned(),
                note: Some(HOSTILE.to_owned()),
                care: false,
            }],
            facts: vec![("Signed by", HOSTILE.to_owned())],
            documents: vec![Document {
                title: HOSTILE.to_owned(),
                digest: "0123456789abcdef".repeat(4),
                text: format!("one = 1\n\n{HOSTILE}\n"),
                reason: Some(HOSTILE.to_owned()),
                changes: vec![Row {
                    what: HOSTILE.to_owned(),
                    before: Some(HOSTILE.to_owned()),
                    after: Some(HOSTILE.to_owned()),
                }],
                sentences: vec![Sentence {
                    text: HOSTILE.to_owned(),
                    note: Some(HOSTILE.to_owned()),
                    care: true,
                }],
                left_out: vec![HOSTILE.to_owned()],
            }],
            signer: HOSTILE.to_owned(),
            removes: Removes::Data,
        };
        let pages = [
            waits(HOSTILE),
            secret(2, HOSTILE, HOSTILE, HOSTILE, HOSTILE, Some(HOSTILE)),
            request(&asked, Foot::Approve(3, Some(HOSTILE))),
            request(&asked, Foot::Touch),
            done(4, HOSTILE, HOSTILE),
            compare(6, HOSTILE, HOSTILE, Some(HOSTILE)),
            stopped(5, HOSTILE, HOSTILE, Some(HOSTILE)),
        ];
        for page in &pages {
            assert!(
                !page.contains("<script") && !page.contains("<img"),
                "{page}"
            );
            assert!(page.contains("&lt;script&gt;"));
            assert!(!page.contains(" style=") && !page.contains(" onclick"));
            for asks in page.split("href=\"").skip(1) {
                assert!(window_asset(asks.split('"').next().unwrap()).is_some());
            }
            assert!(!page.contains(" src=\""), "{page}");
        }
        let css = window_asset("/window.css").unwrap().bytes;
        let css = std::str::from_utf8(css).unwrap();
        assert_eq!(css.matches("url(").count(), 2);
        for asks in css.split("url(\"").skip(1) {
            let font = window_asset(asks.split('"').next().unwrap()).unwrap();
            assert_eq!(&font.bytes[..4], b"wOF2");
        }
        assert!(window_asset("/").is_none() && window_asset("/window.js").is_none());
        assert!(!POLICY.contains("script") && !POLICY.contains("http"));
    }

    /// Return in the field compares. It does not leave.
    #[test]
    fn the_first_button_of_a_field_is_its_own() {
        let page = compare(6, "app-1", "key", None);
        let form = page.split("<form").nth(1).unwrap();
        let first = form
            .split("<button")
            .skip(1)
            .find(|button| !button.contains(" form=\"leave\""))
            .unwrap();
        assert!(first.contains("value=\"compare\""), "{page}");
        assert!(page.contains("<form id=\"leave\" method=\"post\" action=\"/6\""));
        for only in ["type=\"password\"", "value=\"answer\""] {
            assert_eq!(secret(2, "a", "b", "c", "d", None).matches(only).count(), 1);
        }
        assert_eq!(
            secret(2, "a", "b", "c", "d", None)
                .matches("<button")
                .count(),
            1
        );
    }

    /// Every line of the text stands there, and the digest in the short form of Horizon's page.
    #[test]
    fn a_document_is_shown_in_full() {
        let text = "format = starwalk-intent\nversion = 2\n\n[container web]\nimage = docker.io/library/nginx\n";
        let asked = Request {
            title: "Approval request from admin-dev".to_owned(),
            says: "Deploy photos to app-1.".to_owned(),
            choices: vec![Choice {
                label: "Who can open it",
                ways: vec![
                    ("open home".to_owned(), "In my network".to_owned(), true),
                    ("open server".to_owned(), "Only here".to_owned(), false),
                ],
            }],
            notes: Vec::new(),
            facts: Vec::new(),
            documents: vec![Document {
                title: "deploy photos to app-1".to_owned(),
                digest: format!("{}{}", "ab12cd", "0".repeat(54) + "9f8e"),
                text: text.to_owned(),
                ..Document::default()
            }],
            signer: "admin-ops".to_owned(),
            removes: Removes::Nothing,
        };
        let page = request(&asked, Foot::Approve(7, None));
        let shown = page
            .split_once("<pre>")
            .unwrap()
            .1
            .split_once("</pre>")
            .unwrap()
            .0;
        assert_eq!(shown.replace("<span>", "").replace("</span>", ""), text);
        assert!(page.contains("ab12cd\u{2026}9f8e"));
        assert!(page.contains("action=\"/7\"") && page.contains("value=\"approve\""));
        assert!(page.contains("value=\"open home\" aria-pressed=\"true\">In my network<"));
        assert!(page.contains("value=\"open server\" aria-pressed=\"false\">Only here<"));
        // While the key waits there is nothing to press.
        let touch = request(&asked, Foot::Touch);
        assert!(!touch.contains("<form") && !touch.contains("<button"));
        assert!(touch.contains("Touch your security key to approve"));
        assert!(touch.contains("In my network") && !touch.contains("Only here"));
    }

    /// What takes something away is red and says so on the button, and what cannot come back looks like nothing else.
    #[test]
    fn a_removal_does_not_look_like_an_approval() {
        let asked = |removes| Request {
            title: "Remove shop from app-1".to_owned(),
            says: String::new(),
            choices: Vec::new(),
            notes: Vec::new(),
            facts: Vec::new(),
            documents: Vec::new(),
            signer: "admin-ops".to_owned(),
            removes,
        };
        for (removes, class, word, touch) in [
            (Removes::Nothing, "<footer>", ">Approve<", "to approve"),
            (
                Removes::App,
                "<footer class=\"bad\">",
                ">Remove app<",
                "to remove the app",
            ),
            (
                Removes::Data,
                "<footer class=\"bad wipes\">",
                ">Delete app and data<",
                "to delete the app and its data",
            ),
        ] {
            let page = request(&asked(removes), Foot::Approve(1, None));
            assert!(page.contains(class) && page.contains(word), "{page}");
            assert!(page.contains("value=\"approve\""));
            let page = request(&asked(removes), Foot::Touch);
            assert!(page.contains(touch), "{page}");
        }
    }

    /// C2 7: a letter outside `!` to `~` is shown, and marked. What has no look of its own is shown as it is written.
    #[test]
    fn a_letter_beyond_english_is_marked() {
        for (written, shown) in [
            ("Europe/Berlin", "Europe/Berlin"),
            (r"Sch\u{f6}ne Fotos", "Sch<mark>\u{f6}</mark>ne Fotos"),
            (r"\u{430}pp", "<mark>\u{430}</mark>pp"),
            (
                r"a\u{202e}b\u{200b}",
                r"a<mark>\u{202e}</mark>b<mark>\u{200b}</mark>",
            ),
            (
                r"one\ntwo\\\s",
                r"one<mark>\n</mark>two<mark>\\</mark><mark>\s</mark>",
            ),
            (r"\e", r"<mark>\e</mark>"),
            (r"\", r"<mark>\</mark>"),
            (r"\u{", r"<mark>\u{</mark>"),
        ] {
            assert_eq!(marked(written).into_string(), shown);
        }
    }
}
