//! The frame of the first setup: its steps on the left, one of them on the right (docs/ui-plan.md section 7). It has no
//! menu, because there is nothing to go to yet.

use maud::{DOCTYPE, Html, html};

use crate::assets::stylesheet;
use crate::icons::dome;

/// A step of several.
#[derive(Clone, Debug)]
pub struct Steps<'a> {
    pub names: &'a [&'a str],
    /// Which one this is, from 1. One more than there are, once all of them are done.
    pub current: usize,
    /// Where a step that is done leads, by its number. Without it they lead nowhere.
    pub to: Option<&'a dyn StepLink>,
    /// Seconds after which the page is loaded again. Never on a page where something is typed.
    pub again: Option<u32>,
    /// What holds for all of them, below the list.
    pub foot: &'a str,
}

/// The address of a step.
pub trait StepLink: std::fmt::Debug {
    fn of(&self, step: usize) -> String;
}

/// How the title is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Headline {
    Plain,
    /// The first and the last page.
    Large,
}

impl Steps<'_> {
    fn list(&self) -> Html {
        html! {
            ol {
                @for (step, name) in (1..).zip(self.names) {
                    @if step < self.current {
                        li class="done" {
                            @if let Some(to) = self.to { a href=(to.of(step)) { (name) span class="hid" { ", done" } } }
                            @else { span { (name) span class="hid" { ", done" } } }
                        }
                    } @else {
                        li { span aria-current=[(step == self.current).then_some("step")] { (name) } }
                    }
                }
            }
        }
    }

    /// The whole page: its title, a line of facts and what is below them.
    #[must_use]
    pub fn draw(&self, title: &str, headline: Headline, facts: Html, body: Html) -> Html {
        html! {
            (DOCTYPE)
            html lang="en" {
                head {
                    meta charset="utf-8";
                    meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover";
                    @if let Some(seconds) = self.again { meta http-equiv="refresh" content=(seconds); }
                    title { (title) " · Horizon setup" }
                    link rel="stylesheet" href=(stylesheet());
                }
                body {
                    a class="skip" href="#main" { "Skip to content" }
                    div class="walk" {
                        header class="steps" {
                            div class="brand" { (dome()) b { "Horizon" } small { "Setup" } }
                            nav aria-label="Steps" { (self.list()) }
                            p { (self.foot) }
                        }
                        main id="main" tabindex="-1" {
                            header class="head" {
                                div {
                                    h1 class=[(headline == Headline::Large).then_some("px")] { (title) }
                                    p { (facts) }
                                }
                            }
                            (body)
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Headline, StepLink, Steps, html};

    #[derive(Debug)]
    struct At;
    impl StepLink for At {
        fn of(&self, step: usize) -> String {
            format!("/at/{step}")
        }
    }

    #[test]
    fn only_a_step_that_is_done_leads_back() {
        let page = |current, to| {
            Steps {
                names: &["One", "Two", "Three"],
                current,
                to,
                again: None,
                foot: "",
            }
            .draw("Two", Headline::Plain, html! {}, html! {})
            .into_string()
        };
        let second = page(2, Some(&At as &dyn StepLink));
        assert!(second.contains("href=\"/at/1\"") && !second.contains("/at/2"));
        assert_eq!(second.matches("aria-current=\"step\"").count(), 1);
        assert!(!page(2, None).contains("/at/"));
        let over = page(4, None);
        assert!(!over.contains("aria-current") && over.matches("class=\"done\"").count() == 3);
    }
}
