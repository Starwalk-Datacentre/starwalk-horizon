//! The line of the log that says why an app is in trouble. When an app starts to fail, Horizon asks its server for the
//! log once and keeps one line of it, in memory only and only for as long as the app fails. An app can print a secret
//! into its log (C6 7), so the pages show the line only to those who may read logs (docs/ui-plan.md section 12).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use sw_api::Fail;
use sw_docs::v2::wire::{Lines, Read, ReadKind};
use tokio::task::JoinSet;

use crate::api::journal;
use crate::seen::{self, Line};
use crate::state::{App, lock};
use crate::views::{self, Node, logs::kind};

/// The most servers that are asked in one round. The others come in the next one.
const MOST_ASKED: usize = 8;
/// An app is asked about again when it failed anew, or when there was no answer, and never sooner than this.
const AGAIN: u64 = 300;
/// The newest lines that are looked through, from this long before the trouble began.
const LINES: u32 = 200;
const BEFORE: u64 = 600;
/// The most characters of a line that are kept.
const LONGEST: usize = 240;

/// The line, and when it was printed. A server with 0.1.0 does not say when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Said {
    pub at: Option<u64>,
    pub text: String,
}

#[derive(Debug)]
struct Entry {
    /// Since when the app fails, as the report said when the server was asked.
    since: u64,
    asked: u64,
    answered: bool,
    said: Option<Said>,
}

/// What is known about the apps that fail, by server and app.
#[derive(Debug, Default)]
pub(crate) struct Trouble(HashMap<(String, String), Entry>);

/// An app to ask about.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ask {
    node: String,
    app: String,
    since: u64,
}

impl Trouble {
    pub(crate) fn said(&self, node: &str, app: &str) -> Option<Said> {
        self.0
            .get(&(node.to_owned(), app.to_owned()))
            .and_then(|entry| entry.said.clone())
    }

    /// Forgets the apps that do not fail any more, and gives those to ask about now: one for each server, since a
    /// server answers one read of logs at a time.
    fn due(&mut self, nodes: &[Node], now: u64) -> Vec<Ask> {
        let mut failing = HashSet::new();
        let mut due = Vec::new();
        for node in nodes.iter().filter(|node| !node.cut) {
            let apps = node.report.iter().flat_map(|report| &report.apps);
            let mut first = None;
            for app in apps.filter(|app| matches!(app.state.as_str(), "failed" | "unhealthy")) {
                let key = (node.name.clone(), app.name.clone());
                let wanted = self.0.get(&key).is_none_or(|entry| {
                    (!entry.answered || entry.since != app.since)
                        && now.saturating_sub(entry.asked) >= AGAIN
                });
                if wanted && first.is_none() && node.reporting(now) {
                    first = Some(Ask {
                        node: node.name.clone(),
                        app: app.name.clone(),
                        since: app.since,
                    });
                }
                failing.insert(key);
            }
            due.extend(first);
        }
        self.0.retain(|key, _| failing.contains(key));
        due.truncate(MOST_ASKED);
        due
    }

    /// Keeps an answer, or that there was none. A line from before stays until there is a newer one.
    fn keep(&mut self, ask: Ask, now: u64, answer: Option<Option<Said>>) {
        let entry = self.0.entry((ask.node, ask.app)).or_insert(Entry {
            since: ask.since,
            asked: now,
            answered: false,
            said: None,
        });
        entry.since = ask.since;
        entry.asked = now;
        entry.answered = answer.is_some();
        if let Some(said) = answer {
            entry.said = said;
        }
    }
}

/// The newest line that speaks of an error, or else the newest one that says anything.
fn telling(list: &[Line]) -> Option<Said> {
    let mut lines = list
        .iter()
        .rev()
        .filter(|line| line.text.chars().any(char::is_alphanumeric));
    let newest = lines.clone().next();
    let line = lines
        .find(|line| kind(&line.text) == Some("e"))
        .or(newest)?;
    let text = line.text.trim();
    let mut short: String = text.chars().take(LONGEST).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    Some(Said {
        at: line.moment.map(|(second, _)| second),
        text: short,
    })
}

/// Asks one server about one app.
async fn ask(app: Arc<App>, ask: Ask) {
    let read = Read {
        id: String::new(),
        kind: ReadKind::Logs,
        app: Some(ask.app.clone()),
        container: None,
        docker: Vec::new(),
        image: None,
        lines: Lines {
            lines: Some(LINES),
            // The clock of a server may be ahead.
            since: Some(ask.since.min(app.now()).saturating_sub(BEFORE)),
            ..Lines::default()
        },
    };
    let answer = match journal::fetch(&app, &ask.node, &read).await {
        Ok(held) => {
            (app.log)(&format!(
                "the logs of {} on {} were read by Horizon, because it fails",
                ask.app, ask.node
            ));
            seen::logs(&held.document, &held.body, &read.lines).map(|found| telling(&found.list))
        }
        // Somebody reads from this server. The next round comes soon.
        Err(Fail::Rate(_)) => return,
        Err(_) => None,
    };
    let now = app.now();
    lock(&app.trouble).keep(ask, now, answer);
}

fn due(app: &App) -> Vec<Ask> {
    let nodes = views::fleet_of(app, views::view(app).as_ref());
    lock(&app.trouble).due(&nodes, app.now())
}

/// Looks for apps that fail, for as long as the web process runs.
pub(crate) async fn watch(app: Arc<App>, every: Duration) {
    loop {
        tokio::time::sleep(every).await;
        let mut asked = JoinSet::new();
        for next in due(&app) {
            asked.spawn(ask(app.clone(), next));
        }
        while asked.join_next().await.is_some() {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(second: u64, text: &str) -> Line {
        Line {
            moment: Some((second, 0)),
            container: None,
            text: text.to_owned(),
        }
    }

    #[test]
    fn the_line_that_tells_most() {
        let list = [
            line(1, "error: first"),
            line(2, " error: no mail server "),
            line(3, "ending"),
            line(4, "}"),
        ];
        let said = telling(&list).unwrap();
        assert_eq!(
            (said.at, said.text.as_str()),
            (Some(2), "error: no mail server")
        );
        // Without an error, the newest that says anything.
        assert_eq!(telling(&list[2..]).unwrap().text, "ending");
        assert_eq!(telling(&list[3..]), None);
        assert_eq!(telling(&[]), None);
        let long = telling(&[line(1, &"x".repeat(1000))]).unwrap().text;
        assert_eq!(long.chars().count(), LONGEST + 1);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn an_answer_is_kept_and_asked_for_once() {
        let ask = |since| Ask {
            node: "web-1".to_owned(),
            app: "blog".to_owned(),
            since,
        };
        let said = Said {
            at: None,
            text: "error: x".to_owned(),
        };
        let mut trouble = Trouble::default();
        trouble.keep(ask(100), 110, Some(Some(said.clone())));
        // The next one got no answer: the line from before stays.
        trouble.keep(ask(900), 910, None);
        assert_eq!(trouble.said("web-1", "blog"), Some(said));
        assert_eq!(trouble.said("web-1", "shop"), None);
        // The new log has no line at all.
        trouble.keep(ask(900), 1300, Some(None));
        assert_eq!(trouble.said("web-1", "blog"), None);
        // No server has it any more.
        assert!(trouble.due(&[], 1400).is_empty());
        assert!(trouble.0.is_empty());
    }
}
