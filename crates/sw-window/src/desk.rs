//! Which page answers which request of the web view.
//!
//! The web view asks for `/` and `/<number>`, for the files that the window has in itself, and it sends forms to
//! `/<number>`. A form that is on the newest page goes to `sw`, and the web view waits for the page that `sw` makes of it.
//! Every other request gets the newest page at once.

use std::borrow::Cow;

use sw_frame::window::{MOST_PAGE, Page};
use sw_ui::window::{INSTALL, POLICY, stopped, waits};
use sw_ui::window_asset;
use zeroize::Zeroizing;

use crate::process::Untrusted;

const HTML: &str = "text/html; charset=utf-8";

/// What the web view gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reply {
    /// The status, as in HTTP.
    pub status: u16,
    /// The media type.
    pub kind: &'static str,
    /// The bytes.
    pub body: Cow<'static, [u8]>,
}

impl Reply {
    /// The rules that go with every answer.
    pub const POLICY: &'static str = POLICY;
}

/// What the program does next.
#[derive(Debug, PartialEq, Eq)]
pub enum Act<R> {
    /// Answers a request of the web view.
    Answer(R, Reply),
    /// Has the web view load this path, because a page came that it did not ask for.
    Load(String),
    /// Sends what was typed on a page to `sw`.
    Send(u32, Zeroizing<Vec<u8>>),
    /// Closes the window.
    Close,
}

/// The pages of one window. `R` is how a request of the web view is answered.
#[derive(Debug)]
pub struct Desk<R> {
    number: u32,
    html: Vec<u8>,
    /// Whether the form of the newest page was sent already.
    sent: bool,
    /// Whether the newest page is the window's own, which `sw` knows nothing of.
    own: bool,
    waiting: Vec<R>,
}

impl<R> Default for Desk<R> {
    fn default() -> Desk<R> {
        Desk::new()
    }
}

impl<R> Desk<R> {
    /// Before `sw` said anything.
    #[must_use]
    pub fn new() -> Desk<R> {
        Desk {
            number: 0,
            html: waits("Opening").into_bytes(),
            sent: true,
            own: false,
            waiting: Vec::new(),
        }
    }

    fn newest(&self) -> Reply {
        Reply {
            status: 200,
            kind: HTML,
            body: Cow::Owned(self.html.clone()),
        }
    }

    /// Shows what is newest: to whoever waits for it, or by loading it.
    fn show(&mut self) -> Vec<Act<R>> {
        let reply = self.newest();
        let waiting = std::mem::take(&mut self.waiting);
        if waiting.is_empty() {
            return vec![Act::Load(format!("/{}", self.number))];
        }
        waiting
            .into_iter()
            .map(|to| Act::Answer(to, reply.clone()))
            .collect()
    }

    /// The web view asks for something.
    pub fn asked(&mut self, method: &str, path: &str, body: Vec<u8>, to: R) -> Vec<Act<R>> {
        let body = Zeroizing::new(body);
        let none = |status| Reply {
            status,
            kind: "text/plain; charset=utf-8",
            body: Cow::Borrowed(b"Nothing is here."),
        };
        if method == "GET"
            && let Some(asset) = window_asset(path)
        {
            let reply = Reply {
                status: 200,
                kind: asset.content_type,
                body: Cow::Borrowed(asset.bytes),
            };
            return vec![Act::Answer(to, reply)];
        }
        let number = path.strip_prefix('/').unwrap_or("x");
        let number: Option<u32> = if number.is_empty() {
            Some(0)
        } else {
            number.parse().ok()
        };
        let Some(number) = number else {
            return vec![Act::Answer(to, none(404))];
        };
        match method {
            "GET" => vec![Act::Answer(to, self.newest())],
            // The only button on a page of the window's own closes it.
            "POST" if self.own => vec![Act::Answer(to, self.newest()), Act::Close],
            "POST" if number == self.number && !self.sent => {
                if body.is_empty() || body.len() > MOST_PAGE {
                    return vec![Act::Answer(to, self.newest())];
                }
                self.sent = true;
                self.waiting.push(to);
                vec![Act::Send(number, body)]
            }
            // The second press of a double click takes the place of the first in the web view, so it waits too.
            "POST" if number == self.number => {
                self.waiting.push(to);
                Vec::new()
            }
            "POST" => vec![Act::Answer(to, self.newest())],
            _ => vec![Act::Answer(to, none(405))],
        }
    }

    /// `sw` made a page.
    pub fn page(&mut self, page: Page) -> Vec<Act<R>> {
        if self.own {
            return Vec::new();
        }
        if page.number != self.number.saturating_add(1) {
            return self.end(false);
        }
        self.number = page.number;
        self.html = page.html;
        self.sent = false;
        self.show()
    }

    fn own(&mut self, title: &str, says: &str, command: Option<&str>) -> Vec<Act<R>> {
        self.own = true;
        self.number = self.number.saturating_add(1);
        self.html = stopped(self.number, title, says, command).into_bytes();
        self.show()
    }

    /// `sw` ended. The window goes with it when that was as it should be.
    pub fn end(&mut self, well: bool) -> Vec<Act<R>> {
        if self.own {
            return Vec::new();
        }
        if well {
            return vec![Act::Close];
        }
        self.own(
            "StarWalk stopped",
            "Something went wrong on this computer. Press the button in Horizon once more. If it happens again, install StarWalk again:",
            Some(INSTALL),
        )
    }

    /// `sw` cannot be started.
    pub fn cannot(&mut self, why: Untrusted) -> Vec<Act<R>> {
        match why {
            Untrusted::Missing => self.own(
                "sw is not on this computer",
                "This window shows what sw says, and sw is not there. This puts it in its place:",
                Some(INSTALL),
            ),
            Untrusted::Open => self.own(
                "sw was not started",
                "Programs that are not root can change /usr/local/bin/sw, so it could show you something else than you approve. Nothing was opened. This puts it back:",
                Some(INSTALL),
            ),
        }
    }

    /// The window was opened without a link.
    pub fn no_link(&mut self) -> Vec<Act<R>> {
        self.own(
            "StarWalk is ready",
            "This window opens by itself when you press a button in Horizon that wants your approval. There is nothing to do here.",
            None,
        )
    }
}
