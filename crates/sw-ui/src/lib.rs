//! The parts of Horizon's pages (docs/ui-plan.md), with classes and no inline
//! styles, so that the content security policy can stay strict (docs/phase1-plan.md section 9). No script
//! anywhere. Every text is escaped by `maud` when it is written; only our own icons are written as they are.

mod assets;
pub mod chart;
pub mod door;
mod headers;
mod icons;
pub mod library;
pub mod page;
pub mod press;
pub mod steps;
mod strokes;
pub mod window;

pub use assets::{Asset, asset, window_asset};
pub use headers::SECURITY_HEADERS;
pub use icons::{Icon, icon};
pub use maud::{Html, html};
