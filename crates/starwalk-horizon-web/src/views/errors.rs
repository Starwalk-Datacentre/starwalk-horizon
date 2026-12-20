//! The error pages (the errors board). The words are fixed, and nothing internal is in them.

use sw_store::Role;
use sw_ui::{Button, Door, Html, error_big, error_card, html, link};

use crate::state::App;

fn page(app: &App, body: Html) -> Html {
    let site = app.site();
    let chips = [site.as_str()];
    sw_ui::door(
        &Door {
            title: &format!("Error · {}", app.config.org),
            label: "Errors",
            chips: &chips,
            foot: "Errors never say more than the person needs.",
            refresh: None,
        },
        body,
    )
}

fn home() -> Html {
    link("Back to Home", "/", Button::Second)
}

pub(crate) fn not_found(app: &App) -> Html {
    page(
        app,
        error_big(
            404,
            "not_found",
            "That page is not here",
            "It may have been removed, or the address is wrong.",
            home(),
        ),
    )
}

pub(crate) fn forbidden(app: &App, role: Role) -> Html {
    let text = format!(
        "You are signed in as {}. Only an Admin may do this. Ask an admin if you need more.",
        super::role_word(role)
    );
    page(
        app,
        html! { div class="row" { (error_card(403, "forbidden", "Your role does not allow this", &text, home())) } },
    )
}

pub(crate) fn stale(app: &App) -> Html {
    page(
        app,
        html! { div class="row" { (error_card(403, "forbidden", "This form is out of date", "Every form carries a token tied to your session. Yours no longer matches, so nothing was sent. Reload the page and try again.", home())) } },
    )
}

pub(crate) fn rate(app: &App, wait: u64) -> Html {
    let text = format!(
        "More than 120 requests came from you in a minute. Wait {wait} seconds, then carry on."
    );
    page(
        app,
        html! { div class="row" { (error_card(429, "rate", "Too many requests", &text, home())) } },
    )
}

pub(crate) fn internal(app: &App) -> Html {
    page(
        app,
        html! { div class="row" { (error_card(500, "internal", "Something went wrong on Horizon", "Nothing was changed. If it happens again, ask root on the Horizon host to run swh doctor.", home())) } },
    )
}
