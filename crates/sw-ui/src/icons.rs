//! The design's icons, on a 24 grid, stroked. Their paths are ours and fixed, so they are written as they are.

use maud::{Html, html};

/// The icons that the pages of step 1.4 use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Home,
    Server,
    Key,
    Lock,
    Check,
    Cross,
    Warn,
    Arrow,
    Plus,
    Users,
    File,
    Download,
    Copy,
    Chevron,
    Term,
    Globe,
    Net,
    Refresh,
    Link,
    Shield,
    Clock,
    Play,
    Inbox,
    Log,
    Sliders,
}

fn paths(icon: Icon) -> &'static str {
    match icon {
        Icon::Home => {
            r#"<path d="M3 11.5 12 4l9 7.5"/><path d="M5.5 10v9.5h13V10"/><path d="M10 19.5v-5h4v5"/>"#
        }
        Icon::Server => {
            r#"<rect x="4" y="4.5" width="16" height="6" rx="1.5"/><rect x="4" y="13.5" width="16" height="6" rx="1.5"/><path d="M7.5 7.5h.01M7.5 16.5h.01"/>"#
        }
        Icon::Key => {
            r#"<circle cx="8" cy="16" r="4"/><path d="m11 13 9.5-9.5"/><path d="m16 8 3 3"/><path d="m13.5 10.5 2 2"/>"#
        }
        Icon::Lock => {
            r#"<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>"#
        }
        Icon::Check => r#"<path d="m5 12.5 4.5 4.5L19 7.5"/>"#,
        Icon::Cross => r#"<path d="M6 6l12 12M18 6 6 18"/>"#,
        Icon::Warn => r#"<path d="M12 4 21 19H3z"/><path d="M12 10v4M12 16.8h.01"/>"#,
        Icon::Arrow => r#"<path d="M5 12h14M13 6l6 6-6 6"/>"#,
        Icon::Plus => r#"<path d="M12 5v14M5 12h14"/>"#,
        Icon::Users => {
            r#"<circle cx="9" cy="8" r="3"/><path d="M3 20a6 6 0 0 1 12 0"/><path d="M16 5.5a3 3 0 0 1 0 5.5"/><path d="M18 20a5 5 0 0 0-3-4.5"/>"#
        }
        Icon::File => r#"<path d="M7 3h7l4 4v14H7z"/><path d="M14 3v4h4M10 12h5M10 16h5"/>"#,
        Icon::Download => r#"<path d="M12 4v11"/><path d="m7 11 5 5 5-5"/><path d="M5 20h14"/>"#,
        Icon::Copy => {
            r#"<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>"#
        }
        Icon::Chevron => r#"<path d="m9 6 6 6-6 6"/>"#,
        Icon::Term => {
            r#"<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>"#
        }
        Icon::Globe => {
            r#"<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.6 3.7 5.6 3.7 9s-1.2 6.4-3.7 9"/><path d="M12 3C9.5 5.6 8.3 8.6 8.3 12s1.2 6.4 3.7 9"/>"#
        }
        Icon::Net => {
            r#"<circle cx="12" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M12 7v5M12 12l-6 5M12 12l6 5"/>"#
        }
        Icon::Refresh => r#"<path d="M20 11a8 8 0 1 0-2.3 6"/><path d="M20 5v6h-6"/>"#,
        Icon::Link => {
            r#"<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1"/><path d="M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>"#
        }
        Icon::Shield => {
            r#"<path d="M12 3 20 6v6c0 4.5-3.2 7.8-8 9-4.8-1.2-8-4.5-8-9V6z"/><path d="m8.5 12 2.5 2.5 4.5-5"/>"#
        }
        Icon::Clock => r#"<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/>"#,
        Icon::Play => r#"<path d="M8 5v14l11-7z"/>"#,
        Icon::Inbox => {
            r#"<path d="M3.5 13.5 6 5h12l2.5 8.5V19h-17z"/><path d="M3.5 13.5H8l1 2.5h6l1-2.5h4.5"/>"#
        }
        Icon::Log => r#"<path d="M4 6h16M4 12h16M4 18h10"/>"#,
        Icon::Sliders => {
            r#"<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/><circle cx="9" cy="17" r="2"/>"#
        }
    }
}

fn svg(which: Icon, class: &str) -> Html {
    html! {
        svg class=(class) viewBox="0 0 24 24" aria-hidden="true" { (Html::from_already_escaped_const(paths(which))) }
    }
}

/// An icon at the size of the text.
#[must_use]
pub fn icon(which: Icon) -> Html {
    svg(which, "ic")
}

#[must_use]
pub fn icon_sm(which: Icon) -> Html {
    svg(which, "ic ic-sm")
}

#[must_use]
pub fn icon_lg(which: Icon) -> Html {
    svg(which, "ic ic-lg")
}

/// The StarWalk mark: a seven by seven dot matrix sparkle.
#[must_use]
pub fn logo() -> Html {
    const CELLS: [(u8, u8); 17] = [
        (3, 0),
        (3, 1),
        (2, 2),
        (3, 2),
        (4, 2),
        (0, 3),
        (1, 3),
        (2, 3),
        (3, 3),
        (4, 3),
        (5, 3),
        (6, 3),
        (2, 4),
        (3, 4),
        (4, 4),
        (3, 5),
        (3, 6),
    ];
    html! {
        svg class="logo" viewBox="0 0 7 7" aria-hidden="true" {
            @for (x, y) in CELLS {
                circle cx=(format!("{x}.5")) cy=(format!("{y}.5")) r=".42" {}
            }
        }
    }
}
