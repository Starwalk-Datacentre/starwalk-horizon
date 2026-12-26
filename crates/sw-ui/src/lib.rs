//! The parts of Horizon's pages, rebuilt from the approved design (docs/mockup) with classes and no inline
//! styles, so that the content security policy can stay strict (docs/phase1-plan.md section 9). No script
//! anywhere. Every text is escaped by `maud` when it is written; only our own icons are written as they are.
//!
//! [`page`], [`press`], [`door`](mod@door) and [`chart`] are the new look (docs/ui-plan.md). The other parts belong to the pages that still
//! have the old one, and go with the last of them.

mod assets;
pub mod chart;
pub mod door;
mod frame;
mod headers;
mod icons;
pub mod library;
pub mod page;
mod parts;
pub mod press;
mod strokes;

pub use assets::{Asset, asset};
pub use frame::{
    AppShell, Door, NavGroup, NavItem, Status, StatusItem, Who, app, door, initials, note_card,
    setup_page, stepper,
};
pub use headers::SECURITY_HEADERS;
pub use icons::{Icon, icon, icon_lg, icon_sm, logo};
pub use maud::{Html, html};
pub use parts::{
    Button, Field, Tone, access_pass, banner, button, card, card_flush, cmd, dot_pill, field,
    import_systems, kv, link, page_head, pill, rail, secret, submit, table, tabs,
};
