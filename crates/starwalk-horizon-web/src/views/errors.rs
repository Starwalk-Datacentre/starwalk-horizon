//! What went wrong. The words are fixed, and nothing internal is in them. These pages need no database and no menu, so
//! that they are there when something else is not.

use sw_store::Role;
use sw_ui::door::{Light, before};
use sw_ui::page::command;
use sw_ui::press::{Look, go};
use sw_ui::{Html, html};

fn page(status: u16, title: &str, what: Html) -> Html {
    before(
        title,
        Light::None,
        html! {
            (what)
            div class="acts" { (go("Back to overview", None, "/", Look::Main)) }
            p class="after" { "Error " (status) }
        },
    )
}

pub(crate) fn not_found() -> Html {
    page(
        404,
        "Page not found",
        html! { p { "It was removed, or the address is wrong." } },
    )
}

pub(crate) fn forbidden(role: Role) -> Html {
    page(
        403,
        "Your role does not allow this",
        html! { p { "You are signed in as " b { (super::role_word(role)) } ". Ask an Admin if you need access." } },
    )
}

pub(crate) fn stale() -> Html {
    page(
        403,
        "This form has expired",
        html! { p { "Nothing was sent. Open the page again and repeat the action." } },
    )
}

pub(crate) fn rate(wait: u64) -> Html {
    page(
        429,
        "Too many requests",
        html! { p { "Horizon takes 120 requests per minute from each user. Try again in " (sw_ui::page::many(usize::try_from(wait).unwrap_or(60), "second")) "." } },
    )
}

pub(crate) fn internal() -> Html {
    page(
        500,
        "Something went wrong in Horizon",
        html! {
            p { "If this was an action, check whether it was carried out before you repeat it. Root finds the reason on the machine of Horizon:" }
            (command("sudo journalctl -u starwalk-horizon-web -n 20"))
        },
    )
}
