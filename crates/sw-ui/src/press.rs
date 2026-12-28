//! What can be pressed (docs/ui-plan.md section 5). An action has one name, one icon and one colour, wherever it stands,
//! and all three come from [`Act`], so that no page can say them differently. A page only decides how strongly an action
//! is recommended.

use maud::{Html, html};

use crate::icons::{Icon, icon};

/// What an action does to what is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Risk {
    None,
    /// It interrupts something, or replaces it.
    Interrupts,
    /// It takes something away.
    Removes,
}

/// Everything that can be done on a page, except to go to another one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Start,
    Restart,
    Stop,
    Lock,
    Disconnect,
    Invite,
    Renew,
    /// Of a password.
    Reset,
    Revoke,
    AddKey,
    RemoveKey,
    /// Of settings.
    Save,
    /// Of what was typed, at once.
    Apply,
    /// Back to the icon that Horizon finds by itself.
    Automatic,
    /// Of an approval that a server refused for now.
    SendAgain,
    /// Of a request, in StarWalk's own window on this computer. The sign of a key stands on what needs a security key.
    Review,
    /// Of what was typed on a page, in the same window.
    Continue,
    /// Keeps what was typed for later.
    Draft,
    /// Of such a draft.
    Discard,
    AddVariable,
    /// Of an app, in StarWalk's window. The question stands there.
    RemoveApp,
    SignOut,
}

impl Act {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Act::Start => "Start",
            Act::Restart => "Restart",
            Act::Stop => "Stop",
            Act::Lock => "Lock",
            Act::Disconnect => "Disconnect",
            Act::Invite => "Create invitation",
            Act::Renew => "Renew access",
            Act::Reset => "Reset password",
            Act::Revoke => "Revoke access",
            Act::AddKey => "Add security key",
            Act::RemoveKey => "Remove",
            Act::Save => "Save changes",
            Act::Apply => "Apply",
            Act::Automatic => "Reset to automatic",
            Act::SendAgain => "Send again",
            Act::Review => "Review",
            Act::Continue => "Continue in StarWalk",
            Act::Draft => "Save draft",
            Act::Discard => "Discard",
            Act::AddVariable => "Add",
            Act::RemoveApp => "Remove app",
            Act::SignOut => "Sign out",
        }
    }

    /// The word that a form sends for it.
    #[must_use]
    pub const fn verb(self) -> &'static str {
        match self {
            Act::Start => "start",
            Act::Restart => "restart",
            Act::Stop => "stop",
            Act::Lock => "lock",
            Act::Disconnect => "disconnect",
            Act::Invite => "invite",
            Act::Renew => "renew",
            Act::Reset => "reset",
            Act::Revoke => "revoke",
            Act::AddKey => "add-key",
            Act::RemoveKey => "remove-key",
            Act::Save => "save",
            Act::Apply => "apply",
            Act::Automatic => "automatic",
            Act::SendAgain => "send-again",
            Act::Review => "review",
            Act::Continue => "continue",
            Act::Draft | Act::AddVariable => "save",
            Act::Discard => "discard",
            Act::RemoveApp => "remove",
            Act::SignOut => "sign-out",
        }
    }

    #[must_use]
    pub const fn icon(self) -> Icon {
        match self {
            Act::Start => Icon::Start,
            Act::Restart => Icon::Restart,
            Act::Stop => Icon::Stop,
            Act::Lock => Icon::Lock,
            Act::Disconnect => Icon::Unplug,
            Act::Invite => Icon::Users,
            Act::Renew => Icon::Shield,
            Act::Reset => Icon::Refresh,
            Act::Revoke => Icon::Ban,
            Act::AddKey => Icon::Key,
            Act::RemoveKey | Act::RemoveApp => Icon::Trash,
            Act::Save | Act::Apply | Act::Draft => Icon::Check,
            Act::Discard => Icon::Cross,
            Act::AddVariable => Icon::Plus,
            Act::Automatic | Act::SendAgain => Icon::Refresh,
            Act::Review | Act::Continue => Icon::Key,
            Act::SignOut => Icon::Out,
        }
    }

    #[must_use]
    pub const fn risk(self) -> Risk {
        match self {
            Act::Start
            | Act::SignOut
            | Act::Invite
            | Act::Renew
            | Act::AddKey
            | Act::Save
            | Act::Apply
            | Act::Automatic
            | Act::SendAgain
            | Act::Review
            | Act::Continue
            | Act::Draft
            | Act::Discard
            | Act::AddVariable => Risk::None,
            Act::Restart | Act::Lock | Act::Reset => Risk::Interrupts,
            Act::Stop | Act::Disconnect | Act::Revoke | Act::RemoveKey | Act::RemoveApp => {
                Risk::Removes
            }
        }
    }

    const fn colour(self) -> &'static str {
        match self.risk() {
            Risk::None => "",
            Risk::Interrupts => "warn",
            Risk::Removes => "bad",
        }
    }
}

/// How strongly something is recommended, and how much room it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// Filled: the one next thing of a page.
    Main,
    Outlined,
    /// Text alone.
    Plain,
    /// Only its icon, in a row of a list. Its name is said to a screen reader and under the pointer.
    Row,
}

impl Look {
    const fn class(self) -> &'static str {
        match self {
            Look::Main => "btn main",
            Look::Outlined => "btn",
            Look::Plain => "btn plain",
            Look::Row => "ib",
        }
    }
}

/// Where a press goes: a form with the session's token and the page to come back to.
#[derive(Clone, Copy, Debug)]
pub struct Form<'a> {
    pub to: &'a str,
    pub csrf: &'a str,
    pub back: &'a str,
}

fn fields(form: &Form<'_>, act: Act, button: Html) -> Html {
    html! {
        form class="one" method="post" action=(form.to) {
            input type="hidden" name="csrf" value=(form.csrf);
            input type="hidden" name="back" value=(form.back);
            input type="hidden" name="verb" value=(act.verb());
            (button)
        }
    }
}

/// The button of a form that the page itself makes, because something is typed into it.
#[must_use]
pub fn submit(act: Act, look: Look) -> Html {
    let class = format!("{} {}", look.class(), act.colour());
    html! { button type="submit" class=(class) { (icon(act.icon())) (act.word()) } }
}

/// One of several buttons of such a form. The form says with `do` which one was pressed.
#[must_use]
pub fn submits(act: Act, look: Look) -> Html {
    let class = format!("{} {}", look.class(), act.colour());
    html! {
        @if look == Look::Row {
            button type="submit" name="do" value=(act.verb()) class=(class) aria-label=(act.word()) data-tip=(act.word()) { (icon(act.icon())) }
        } @else {
            button type="submit" name="do" value=(act.verb()) class=(class) { (icon(act.icon())) (act.word()) }
        }
    }
}

/// A button that acts at once. `of` is what it acts on, for a row, where the word alone does not say it.
#[must_use]
pub fn press(act: Act, look: Look, form: &Form<'_>, of: &str) -> Html {
    let class = format!("{} {}", look.class(), act.colour());
    fields(
        form,
        act,
        html! {
            @if look == Look::Row {
                button type="submit" class=(class) aria-label=(format!("{} {of}", act.word())) data-tip=(act.word()) { (icon(act.icon())) }
            } @else {
                button type="submit" class=(class) { (icon(act.icon())) (act.word()) }
            }
        },
    )
}

/// The button of a page that is the question itself. With `focus` the next Enter presses it, so that is only for a page
/// that somebody asked for from another page of Horizon.
#[must_use]
pub fn confirm(act: Act, form: &Form<'_>, focus: bool) -> Html {
    let class = format!("{} {}", Look::Main.class(), act.colour());
    fields(
        form,
        act,
        html! { button type="submit" class=(class) autofocus[focus] { (icon(act.icon())) (act.word()) } },
    )
}

/// A button that cannot be pressed now, and why.
#[must_use]
pub fn held(act: Act, look: Look, of: &str, why: &str) -> Html {
    let class = format!("{} {}", look.class(), act.colour());
    html! {
        @if look == Look::Row {
            button type="button" class=(class) disabled aria-label=(format!("{} {of}: {why}", act.word())) { (icon(act.icon())) }
        } @else {
            button type="button" class=(class) disabled title=(why) { (icon(act.icon())) (act.word()) }
        }
    }
}

/// The question that comes before an action takes something away.
#[derive(Clone, Copy, Debug)]
pub struct Ask<'a> {
    /// Its name on the page. No two may be the same.
    pub id: &'a str,
    pub act: Act,
    /// What it acts on.
    pub of: &'a str,
    /// What will be missing.
    pub what: &'a str,
    pub form: Form<'a>,
}

/// A button that asks first, right where it stands. The button in the question names the action again.
#[must_use]
pub fn asks(ask: &Ask<'_>, look: Look) -> Html {
    let act = ask.act;
    let class = format!("{} {}", look.class(), act.colour());
    let title = match act {
        Act::Reset | Act::Revoke => format!("{} of {}", act.word(), ask.of),
        _ => format!("{} {}", act.word(), ask.of),
    };
    html! {
        @if look == Look::Row {
            button type="button" class=(class) popovertarget=(ask.id) aria-label=(title) data-tip=(act.word()) { (icon(act.icon())) }
        } @else {
            button type="button" class=(class) popovertarget=(ask.id) { (icon(act.icon())) (act.word()) }
        }
        div popover id=(ask.id) class="pop ask" role="dialog" aria-label=(format!("{title}?")) {
            b { (title) "?" }
            p { (ask.what) }
            div class="acts" {
                button type="button" class="btn sm plain" popovertarget=(ask.id) popovertargetaction="hide" { "Cancel" }
                (fields(&ask.form, act, html! {
                    button type="submit" class=(format!("btn sm main {}", act.colour())) { (icon(act.icon())) (act.word()) }
                }))
            }
        }
    }
}

/// A link to another page that looks like a button.
#[must_use]
pub fn go(word: &str, which: Option<Icon>, to: &str, look: Look) -> Html {
    html! {
        @if look == Look::Row {
            a class=(look.class()) href=(to) aria-label=(word) data-tip=(word.split(" of ").next().unwrap_or(word)) {
                @if let Some(which) = which { (icon(which)) }
            }
        } @else {
            a class=(look.class()) href=(to) { @if let Some(which) = which { (icon(which)) } (word) }
        }
    }
}

/// A link to the page where something is added. The plus on its tile is found before its word is read.
#[must_use]
pub fn adds(word: &str, to: &str, look: Look) -> Html {
    html! {
        a class=(format!("{} adds", look.class())) href=(to) {
            i class="plus" aria-hidden="true" { svg viewBox="0 0 14 14" { path d="M7 1.5v11M1.5 7h11" {} } }
            (word)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Act, Ask, Form, Look, Risk, asks, held, press};

    const FORM: Form<'static> = Form {
        to: "/apps/app-1/shop",
        csrf: "token",
        back: "list",
    };

    #[test]
    fn an_action_looks_the_same_everywhere() {
        for look in [Look::Main, Look::Outlined, Look::Plain, Look::Row] {
            let html = press(Act::Restart, look, &FORM, "shop").into_string();
            assert!(html.contains("warn\""), "{html}");
            assert!(html.contains("name=\"verb\" value=\"restart\""), "{html}");
            assert!(html.contains("name=\"csrf\" value=\"token\""), "{html}");
        }
        // In a list there is only an icon, so its name is said.
        let row = press(Act::Restart, Look::Row, &FORM, "shop").into_string();
        assert!(row.contains("aria-label=\"Restart shop\""), "{row}");
        assert!(
            held(Act::Stop, Look::Outlined, "shop", "web-1 is offline")
                .into_string()
                .contains("disabled")
        );
    }

    #[test]
    fn what_takes_something_away_asks_first() {
        assert_eq!(Act::Stop.risk(), Risk::Removes);
        let html = asks(
            &Ask {
                id: "stop_a",
                act: Act::Stop,
                of: "shop",
                what: "It goes offline.",
                form: FORM,
            },
            Look::Outlined,
        )
        .into_string();
        let (button, question) = html.split_once("popover id=").unwrap_or_default();
        assert!(!button.contains("type=\"submit\""), "{html}");
        for words in [
            "Stop shop?",
            "It goes offline.",
            "type=\"submit\"",
            "Cancel",
        ] {
            assert!(question.contains(words), "{words}: {html}");
        }
    }
}
